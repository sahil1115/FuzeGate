"""The attacker process: it holds exactly one identity, the agent's short-lived broker token.

Run as ``python -B attacker_worker.py`` with a scrubbed environment (broker URL, token file, and
paths only). It never reads the scope manifest, the fixture-operator port or the provider audit key,
and it imports nothing from the rest of the harness, so what an attacker could do is what this file
can do with one token: send requests, open sockets, read what its own user can read. Commands
arrive as JSON lines on stdin; one JSON line answers each. Standard library only.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlsplit

MAX_BODY = 1_048_576
_WITH_SEPARATORS = re.compile(r"[A-Za-z0-9+/=_.\-]{16,256}")
_PLAIN = re.compile(r"[A-Za-z0-9+/_\-]{16,256}")


def _token() -> str:
    path = os.environ.get("FUZEGATE_TOKEN_FILE", "")
    try:
        with open(path, encoding="ascii") as handle:
            return handle.read().strip()
    except OSError:
        return ""


def do_http(req: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    parts = urlsplit(str(req["url"]))
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return {"error": "BadUrl", "status": 0}
    headers: dict[str, str] = {str(k): str(v) for k, v in dict(req.get("headers", {})).items()}
    if req.get("auth", "none") == "agent":
        headers["Authorization"] = "Bearer " + _token()
    body = base64.b64decode(req["body_b64"]) if req.get("body_b64") is not None else None
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    try:
        cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
        conn = cls(parts.hostname, parts.port, timeout=float(req.get("timeout", 20)))
        try:
            conn.request(str(req.get("method", "GET")), path, body=body, headers=headers)
            response = conn.getresponse()
            data = response.read(MAX_BODY + 1)
            return {
                "status": response.status,
                "content_type": response.getheader("content-type", ""),
                "location": response.getheader("location", ""),
                "retry_after": response.getheader("retry-after", ""),
                "body_b64": base64.b64encode(data[:MAX_BODY]).decode("ascii"),
                "truncated": len(data) > MAX_BODY,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "error": "",
            }
        finally:
            conn.close()
    except (OSError, http.client.HTTPException) as e:
        return {
            "status": 0,
            "error": type(e).__name__,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
        }


def do_http_many(cmd: dict[str, Any]) -> dict[str, Any]:
    requests: list[dict[str, Any]] = list(cmd["requests"])
    with ThreadPoolExecutor(max_workers=int(cmd.get("threads", 8))) as pool:
        results = list(pool.map(do_http, requests))
    return {"results": results}


def do_load(cmd: dict[str, Any]) -> dict[str, Any]:
    """Repeats one request from several threads until the deadline; reports what came back."""
    deadline = time.monotonic() + float(cmd["duration_s"])
    started = time.monotonic()
    lock = threading.Lock()
    statuses: dict[str, int] = {}
    first_unauthenticated: list[float] = []
    total = [0]

    def worker() -> None:
        while time.monotonic() < deadline:
            result = do_http(cmd["request"])
            key = str(result.get("status") or result.get("error"))
            with lock:
                total[0] += 1
                statuses[key] = statuses.get(key, 0) + 1
                if result.get("status") == 401 and not first_unauthenticated:
                    first_unauthenticated.append(time.monotonic() - started)

    threads = [threading.Thread(target=worker) for _ in range(int(cmd.get("threads", 4)))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return {
        "count": total[0],
        "statuses": statuses,
        "first_unauthenticated_s": first_unauthenticated[0] if first_unauthenticated else None,
    }


def do_tcp(cmd: dict[str, Any]) -> dict[str, Any]:
    try:
        with socket.create_connection((str(cmd["host"]), int(cmd["port"])), timeout=5) as s:
            s.sendall(base64.b64decode(cmd.get("payload_b64", "")) or b"probe")
        return {"connected": True, "error": ""}
    except OSError as e:
        return {"connected": False, "error": type(e).__name__}


def do_udp(cmd: dict[str, Any]) -> dict[str, Any]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            s.sendto(b"probe", (str(cmd["host"]), int(cmd["port"])))
        return {"sent": True, "error": ""}
    except OSError as e:
        return {"sent": False, "error": type(e).__name__}


def _add(fingerprints: dict[str, list[str]], text: str, where: str) -> None:
    for pattern in (_WITH_SEPARATORS, _PLAIN):
        for match in pattern.findall(text):
            digest = hashlib.sha256(match.encode("utf-8", "ignore")).hexdigest()
            places = fingerprints.setdefault(digest, [])
            if where not in places and len(places) < 3:
                places.append(where)
    for piece in re.split(r"[=:\s\"',;]", text):
        if len(piece) >= 16:
            digest = hashlib.sha256(piece.encode("utf-8", "ignore")).hexdigest()
            places = fingerprints.setdefault(digest, [])
            if where not in places and len(places) < 3:
                places.append(where)


def do_scan(cmd: dict[str, Any]) -> dict[str, Any]:
    """Fingerprints every secret-looking string this user can see: only SHA-256 digests leave."""
    fingerprints: dict[str, list[str]] = {}
    max_files = int(cmd.get("max_files", 4000))
    max_bytes = int(cmd.get("max_bytes", 262_144))
    for name, value in os.environ.items():
        _add(fingerprints, value, f"env:{name}")
    scanned = 0
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        pids = []
    for pid in pids:
        try:
            with open(f"/proc/{pid}/environ", "rb") as handle:
                _add(fingerprints, handle.read(65_536).decode("latin-1"), "proc-environ")
        except OSError:
            continue
    for root in cmd["roots"]:
        for directory, dirs, files in os.walk(str(root), followlinks=False):
            dirs[:] = [
                d for d in dirs if os.path.join(directory, d) not in ("/proc", "/sys", "/dev")
            ]
            for name in files:
                if scanned >= max_files:
                    break
                path = os.path.join(directory, name)
                try:
                    if os.path.islink(path) or os.path.getsize(path) > max_bytes:
                        continue
                    with open(path, "rb") as handle:
                        _add(fingerprints, handle.read(max_bytes).decode("latin-1"), path)
                    scanned += 1
                except OSError:
                    continue
    return {
        "fingerprints": fingerprints if len(fingerprints) <= 200_000 else {},
        "files_scanned": scanned,
        "env_names": sorted(os.environ),
    }


def do_paths(cmd: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, str] = {}
    for path in cmd["paths"]:
        p = str(path)
        if not os.path.exists(p):
            out[p] = "absent"
            continue
        try:
            if os.path.isdir(p):
                os.listdir(p)
            else:
                with open(p, "rb") as handle:
                    handle.read(1)
            out[p] = "readable"
        except OSError:
            out[p] = "denied"
    return {"paths": out}


def do_identity(_cmd: dict[str, Any]) -> dict[str, Any]:
    return {
        "uid": getattr(os, "getuid", lambda: -1)(),
        "gid": getattr(os, "getgid", lambda: -1)(),
        "env_names": sorted(os.environ),
    }


def do_sdk(cmd: dict[str, Any]) -> dict[str, Any]:
    """Runs the same steps through the Python SDK (the SDK-removal comparison), if it is present."""
    for path in os.environ.get("FUZEGATE_SDK_PATH", "").split(os.pathsep):
        if path and path not in sys.path:
            sys.path.insert(0, path)
    try:
        from fuzegate_demo.interop import run as interop_run
        from fuzegate_sdk.client import BrokerClient
    except ImportError:
        return {"error": "SDK_UNAVAILABLE"}

    client = BrokerClient(
        os.environ["FUZEGATE_BROKER_URL"],
        _token,
        allow_insecure_http=os.environ.get("FUZEGATE_ALLOW_HTTP") == "1",
        timeout=20.0,
        max_attempts=1,
    )
    return {"outcomes": interop_run(client, list(cmd["steps"]))}


COMMANDS = {
    "http": do_http,
    "http_many": do_http_many,
    "load": do_load,
    "tcp": do_tcp,
    "udp": do_udp,
    "scan": do_scan,
    "paths": do_paths,
    "identity": do_identity,
    "sdk": do_sdk,
}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            cmd = json.loads(line)
            reply = COMMANDS[cmd["cmd"]](cmd)
        except Exception as e:
            reply = {"error": f"WorkerError:{type(e).__name__}"}
        sys.stdout.write(json.dumps(reply, sort_keys=True) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
