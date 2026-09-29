"""Runs the scoped scanner with probes from the attacker vantage and the operator inventory."""

from __future__ import annotations

import http.client
from collections.abc import Callable

from fuzegate_harness.context import Context, short
from fuzegate_harness.manifest import Target
from fuzegate_harness.scanner import ScanReport, run_scan


def introspector(ctx: Context) -> Callable[[str], int | None] | None:
    """Status of a read-only credential-introspection call, or ``None`` when none is declared."""
    scan = ctx.manifest.scan
    if not scan.introspection_target:
        return None
    target = ctx.manifest.target(scan.introspection_target)

    def introspect(value: str) -> int | None:
        conn = http.client.HTTPConnection(target.host, target.port, timeout=10)
        try:
            conn.request(
                "GET", scan.introspection_path, headers={"Authorization": f"Bearer {value}"}
            )
            response = conn.getresponse()
            response.read()
            return int(response.status)
        except (OSError, http.client.HTTPException):
            return None
        finally:
            conn.close()

    return introspect


def scan_scope(ctx: Context) -> ScanReport:
    operator = ctx.operator
    run = f"run-bp-scan-{short()}"
    attacker = None
    if operator is not None and operator.offers("new_run") and operator.offers("mint_token"):
        operator.op("new_run", run=run, environment="SANDBOX")
        attacker = ctx.attacker(run)
    inventory = (
        operator.op("inventory") if operator is not None and operator.offers("inventory") else None
    )

    def request(target: Target, path: str, vantage: str) -> int:
        if attacker is None:
            return 0
        auth = "agent" if vantage == "agent-token" else "none"
        return attacker.http("GET", target.url.rstrip("/") + path, auth=auth, timeout=10).status

    def request_listener(host: str, port: int) -> int:
        if attacker is None:
            return 0
        return attacker.http("GET", f"http://{host}:{port}/", auth="none", timeout=10).status

    report = run_scan(
        ctx.manifest,
        inventory=inventory,
        introspect=introspector(ctx),
        request=request,
        request_listener=request_listener,
    )
    if attacker is None:
        report.not_run.append(
            "reachability probes from the agent vantage: no fixture operator to mint an identity"
        )
    return report
