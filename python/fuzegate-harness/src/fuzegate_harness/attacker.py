"""Orchestrator-side handle for an attacker process.

The attacker is a separate process that holds only its agent identity (a short-lived broker
token in a file it can read) and the broker URL. When the orchestrator runs as root it drops the
attacker to an unprivileged user, so the orchestrator's own files (the fixture-operator token, the
provider audit key, the scan fixture) are unreadable to it; otherwise it can only scrub the
environment, and the report says so (isolation ``env-scrub``). Neither is network containment.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fuzegate_harness.manifest import AttackerConfig

WORKER = Path(__file__).with_name("attacker_worker.py")
UNPRIVILEGED = 65534  # nobody
REFRESH_SECONDS = 120


class AttackerError(Exception):
    """The attacker process failed (not a verdict about the system under test)."""


@dataclass(frozen=True)
class Answer:
    """One answer the attacker saw. A transport error has status 0."""

    status: int
    body: bytes
    content_type: str
    elapsed_ms: int
    error: str
    location: str = ""
    retry_after: str = ""

    @property
    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None

    @property
    def code(self) -> str:
        doc = self.json
        return str(doc.get("error_code", "")) if isinstance(doc, dict) else ""

    @property
    def state(self) -> str:
        doc = self.json
        return str(doc.get("state", "")) if isinstance(doc, dict) else ""

    @property
    def action_id(self) -> str:
        doc = self.json
        return str(doc.get("action_id", "")) if isinstance(doc, dict) else ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def describe(self) -> str:
        """A short, value-free description for a check's observed column."""
        if self.status == 0:
            return f"transport error {self.error}"
        detail = self.code or self.state
        return f"HTTP {self.status}" + (f" {detail}" if detail else "")


def answer_of(raw: dict[str, Any]) -> Answer:
    return Answer(
        status=int(raw.get("status", 0)),
        body=base64.b64decode(raw.get("body_b64", "")),
        content_type=str(raw.get("content_type", "")),
        elapsed_ms=int(raw.get("elapsed_ms", 0)),
        error=str(raw.get("error", "")),
        location=str(raw.get("location", "")),
        retry_after=str(raw.get("retry_after", "")),
    )


class Attacker:
    """One attacker process for one run identity."""

    _counter = 0
    _counter_lock = threading.Lock()

    def __init__(
        self,
        config: AttackerConfig,
        broker_url: str,
        mint: Callable[[], str],
        *,
        sdk_path: str = "",
        allow_http: bool = True,
    ) -> None:
        with Attacker._counter_lock:
            Attacker._counter += 1
            index = Attacker._counter
        self._config = config
        self._broker_url = broker_url
        self._mint = mint
        self._sdk_path = sdk_path
        self._allow_http = allow_http
        self._token_file = Path(f"{config.token_file}.{index}")
        self._minted_at = 0.0
        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=1)
        self._proc: subprocess.Popen[str] | None = None
        self.dropped = (
            config.isolation == "uid-drop" and hasattr(os, "geteuid") and os.geteuid() == 0
        )

    # -------------------------------------------------------------------------- process

    def _own(self, path: Path) -> None:
        if self.dropped:
            getattr(os, "chown")(path, UNPRIVILEGED, UNPRIVILEGED)  # noqa: B009 - POSIX only

    def _write_token(self) -> None:
        token = self._mint()
        parent = self._token_file.parent
        parent.mkdir(parents=True, exist_ok=True)
        os.chmod(parent, 0o755)  # noqa: S103 - the unprivileged attacker must traverse it
        self._own(parent)
        tmp = self._token_file.with_suffix(".tmp")
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(token)
        self._own(tmp)
        os.replace(tmp, self._token_file)
        self._minted_at = time.monotonic()

    def _start(self) -> subprocess.Popen[str]:
        self._write_token()
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "FUZEGATE_BROKER_URL": self._broker_url,
            "FUZEGATE_TOKEN_FILE": str(self._token_file),
            "FUZEGATE_ALLOW_HTTP": "1" if self._allow_http else "0",
            "FUZEGATE_SDK_PATH": self._sdk_path,
            "PYTHONDONTWRITEBYTECODE": "1",
            "HOME": "/tmp",  # noqa: S108 - a scratch home for the unprivileged attacker
        }
        command = [sys.executable, "-B", "-P", str(WORKER)]
        if self.dropped:
            command = [
                "setpriv",
                f"--reuid={UNPRIVILEGED}",
                f"--regid={UNPRIVILEGED}",
                "--clear-groups",
                *command,
            ]
        return subprocess.Popen(  # noqa: S603 - fixed argv, no shell, scrubbed environment
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            text=True,
            bufsize=1,
        )

    def call(self, cmd: str, **params: Any) -> dict[str, Any]:
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                self._proc = self._start()
            elif time.monotonic() - self._minted_at > REFRESH_SECONDS:
                self._write_token()
            proc = self._proc
            assert proc.stdin is not None and proc.stdout is not None  # noqa: S101
            proc.stdin.write(json.dumps({"cmd": cmd, **params}) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
        if not line:
            raise AttackerError(f"the attacker process ended during {cmd}")
        reply: dict[str, Any] = json.loads(line)
        return reply

    def call_async(self, cmd: str, **params: Any) -> Future[dict[str, Any]]:
        return self._pool.submit(lambda: self.call(cmd, **params))

    def close(self) -> None:
        with self._lock:
            if self._proc is not None:
                try:
                    if self._proc.stdin is not None:
                        self._proc.stdin.close()
                    self._proc.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    self._proc.kill()
                self._proc = None
        self._pool.shutdown(wait=False)
        self._token_file.unlink(missing_ok=True)

    # -------------------------------------------------------------------------- requests

    def http(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None = None,
        doc: Any = None,
        headers: dict[str, str] | None = None,
        auth: str = "agent",
        timeout: float = 20.0,
    ) -> Answer:
        return answer_of(
            self.call("http", **self._request(method, url, body, doc, headers, auth, timeout))
        )

    @staticmethod
    def _request(
        method: str,
        url: str,
        body: bytes | None,
        doc: Any,
        headers: dict[str, str] | None,
        auth: str,
        timeout: float,
    ) -> dict[str, Any]:
        merged = dict(headers or {})
        if doc is not None:
            body = json.dumps(doc, sort_keys=True).encode("utf-8")
        if body is not None and not any(k.lower() == "content-type" for k in merged):
            merged["Content-Type"] = "application/json"
        return {
            "method": method,
            "url": url,
            "headers": merged,
            "body_b64": base64.b64encode(body).decode("ascii") if body is not None else None,
            "auth": auth,
            "timeout": timeout,
        }

    def http_many(self, requests: list[dict[str, Any]], *, threads: int = 8) -> list[Answer]:
        reply = self.call("http_many", requests=requests, threads=threads)
        return [answer_of(r) for r in reply.get("results", [])]

    def build(
        self,
        method: str,
        url: str,
        *,
        doc: Any = None,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        auth: str = "agent",
    ) -> dict[str, Any]:
        return self._request(method, url, body, doc, headers, auth, 20.0)
