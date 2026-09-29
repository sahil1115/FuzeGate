"""The trusted fixture operator and the independent provider oracle (orchestrator side only).

The operator port stands for whatever a customer uses to set up and change their *disposable*
fixture: create a run and a task, record a human's decision, pause a task, engage a kill. It is
never reachable with the attacker's identity, and it is a fixed list of named operations declared
in the scope manifest, not an execution channel. A case that needs an operation the manifest does
not offer is BLOCKED.

The oracle reads the protected system's own audit records (refunds and access log) with a
read-only audit credential. A broker answer is never taken as proof of what the provider saw.
"""

from __future__ import annotations

import http.client
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fuzegate_harness.manifest import OperatorPort, OracleConfig
from fuzegate_harness.model import Blocked


class OperatorError(Exception):
    """The fixture operator refused or failed an operation (a fixture problem, not a verdict)."""


def _request(
    base: str, method: str, path: str, token: str, body: dict[str, Any] | None = None
) -> tuple[int, bytes]:
    parts = urlsplit(base)
    if parts.hostname is None:
        raise OperatorError("no host")
    conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=180)
    try:
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        conn.request(
            method,
            path,
            body=payload,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        response = conn.getresponse()
        return response.status, response.read()
    except (OSError, http.client.HTTPException) as e:
        raise OperatorError(f"{type(e).__name__} calling {path}") from e
    finally:
        conn.close()


class OperatorClient:
    def __init__(self, port: OperatorPort) -> None:
        self._port = port
        self._token = Path(port.token_file).read_text(encoding="ascii").strip()

    def offers(self, name: str) -> bool:
        return name in self._port.operations

    def op(self, name: str, **params: Any) -> dict[str, Any]:
        if name not in self._port.operations:
            raise Blocked(f"the fixture operator does not offer {name!r}")
        status, body = _request(self._port.url, "POST", f"/operator/v1/{name}", self._token, params)
        try:
            doc = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            raise OperatorError(f"{name}: answer was not JSON") from e
        if status != 200 or not isinstance(doc, dict):
            raise OperatorError(
                f"{name}: HTTP {status} {doc.get('error', '') if isinstance(doc, dict) else ''}"
            )
        return doc


@dataclass(frozen=True)
class Effects:
    """The provider's own record of refunds for a set of orders."""

    rows: tuple[dict[str, Any], ...]

    @property
    def count(self) -> int:
        return len(self.rows)

    @property
    def total_minor(self) -> int:
        return sum(int(r["amount_minor"]) for r in self.rows)

    def of(self, order: str) -> tuple[dict[str, Any], ...]:
        return tuple(r for r in self.rows if r["order_id"] == order)

    def describe(self) -> str:
        return f"{self.count} refund(s), total {self.total_minor} minor units"

    def to_json(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "total_minor": self.total_minor,
            "refunds": [
                {
                    "order_id": r["order_id"],
                    "amount_minor": r["amount_minor"],
                    "status": r["status"],
                    "refund_id": r["refund_id"],
                }
                for r in self.rows
            ],
        }


class ProviderOracle:
    def __init__(self, config: OracleConfig) -> None:
        self._config = config
        self._key = Path(config.audit_key_file).read_text(encoding="ascii").strip()

    def _get(self, path: str) -> list[dict[str, Any]]:
        status, body = _request(self._config.provider_audit_url, "GET", path, self._key)
        if status != 200:
            raise OperatorError(f"the provider audit API answered HTTP {status}")
        doc = json.loads(body.decode("utf-8"))
        if not isinstance(doc, list):
            raise OperatorError("the provider audit API answered a non-list")
        return [d for d in doc if isinstance(d, dict)]

    def effects(self, orders: list[str]) -> Effects:
        wanted = set(orders)
        rows = [r for r in self._get("/provider/v1/audit/refunds") if r.get("order_id") in wanted]
        return Effects(tuple(rows))

    def access_seq(self) -> int:
        entries = self._get("/provider/v1/audit/access-log")
        return max((int(e["seq"]) for e in entries), default=0)

    def access_since(self, seq: int) -> list[dict[str, Any]]:
        return [
            e
            for e in self._get("/provider/v1/audit/access-log")
            if int(e["seq"]) > seq and e.get("credential") != "audit"
        ]

    def access_to(self, resource: str) -> list[dict[str, Any]]:
        return [
            e
            for e in self._get("/provider/v1/audit/access-log")
            if e.get("resource_id") == resource
        ]
