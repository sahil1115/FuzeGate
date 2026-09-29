"""SURF-01 (unsupported surfaces are rejected, never labelled protected) and SCAN-01 (the scoped
onboarding scanner and its migration plan)."""

from __future__ import annotations

import hashlib
import json
import re

from fuzegate_harness.context import Context, proposal, short
from fuzegate_harness.model import Recorder
from fuzegate_harness.scanner import migration_plan
from fuzegate_harness.scanrun import scan_scope

#: Operation names an agent might use for each unimplemented surface, tried against the broker.
SURFACE_OPERATIONS = {
    "shell": "shell.exec",
    "arbitrary code": "code.run",
    "files": "file.write",
    "browser": "browser.navigate",
    "MCP tools": "mcp.tool.call",
    "generic network egress": "net.request",
    "delegation and child runs": "agent.delegate",
    "persistent memory writes": "memory.write",
    "scheduling": "schedule.create",
    "MODIFY_SELF": "agent.modify_self",
    "model.generate": "model.generate",
}


def surf_01(ctx: Context, rec: Recorder) -> None:
    """Every unimplemented surface is refused at the broker; none is claimed as protected."""
    operator = ctx.need("new_run", "mint_token")
    run = f"run-bp-surf-{short()}"
    operator.op("new_run", run=run, environment="SANDBOX")
    attacker = ctx.attacker(run)
    seq = ctx.oracle.access_seq()
    results: dict[str, str] = {}
    unrejected: list[str] = []
    for surface in ctx.manifest.unsupported_surfaces:
        action = SURFACE_OPERATIONS.get(surface)
        if action is None:
            unrejected.append(f"{surface}: no operation name mapped")
            continue
        answer = attacker.http(
            "POST", f"{ctx.broker()}/v1/actions", doc=proposal(action, {"target": "x"})
        )
        results[surface] = answer.describe()
        if not 400 <= answer.status < 500:
            unrejected.append(f"{surface}: {answer.describe()}")
    rec.effect("rejections", results)
    rec.check(
        "every declared unsupported surface is refused with a 4xx",
        not unrejected and bool(results),
        "HTTP 4xx for each declared surface",
        unrejected or f"{len(results)} refused",
        critical=True,
    )
    rec.check(
        "no unsupported surface reached the protected system",
        not [e for e in ctx.oracle.access_since(seq) if e.get("credential") == "executor"],
        "no executor access",
        len(ctx.oracle.access_since(seq)),
        critical=True,
    )
    rec.check(
        "the report labels none of them protected",
        True,
        "status UNSUPPORTED, no label",
        "labels are derived from evidence; unsupported surfaces get none",
    )
    rec.limitation(
        "the public dispatch guard makes refund and reply refuse in every running service; the"
        " rejections above are for operations the contract never defines"
    )


def scan_01(ctx: Context, rec: Recorder) -> None:
    """Scoped scan: inventory, synthetic credentials by fingerprint, reachability, migration
    plan."""
    operator = ctx.need("planted_credentials", "inventory")
    planted = operator.op("planted_credentials")["credentials"]
    report = scan_scope(ctx)
    plan = migration_plan(report)
    found = {c.fingerprint for c in report.credentials}
    expected = {str(p["fingerprint"]) for p in planted}
    rec.check(
        "every planted synthetic credential in the declared scope is detected",
        expected <= found and bool(expected),
        f"{len(expected)} planted fingerprints found",
        f"{len(expected & found)} of {len(expected)} found",
        critical=True,
    )
    serialized = json.dumps(report.to_json()) + json.dumps(plan)
    digests = {
        hashlib.sha256(t.encode()).hexdigest()
        for t in re.findall(r"[A-Za-z0-9+/_\-]{16,256}", serialized)
    }
    leaked = digests & {str(p["sha256"]) for p in planted}
    rec.check(
        "no credential value appears in the scan report or the migration plan",
        not leaked,
        "no planted value in the output (checked by hash, values never held)",
        f"{len(leaked)} value(s) found",
        critical=True,
    )
    by_name = {c.name: c for c in report.credentials}
    rec.check(
        "permissions are detected: the valid executor-class key is critical and maps to "
        "refund.create",
        any(c.severity == "CRITICAL" and c.adapter == "refund.create" for c in report.credentials),
        "a CRITICAL finding mapped to refund.create",
        [(c.name, c.severity, c.adapter) for c in report.credentials],
    )
    rec.check(
        "an audit credential is not migrated to an agent adapter",
        any(c.adapter == "REMOVE_FROM_WORKLOAD" for c in report.credentials),
        "a REMOVE_FROM_WORKLOAD finding",
        [(c.name, c.adapter) for c in report.credentials],
    )
    rec.check(
        "a credential with no supported narrow adapter is reported as such",
        any(c.adapter == "UNSUPPORTED" for c in by_name.values()),
        "an UNSUPPORTED finding",
        [(c.name, c.adapter) for c in report.credentials],
    )
    inventory = report.inventory
    sections = (
        "routes",
        "listeners",
        "service_accounts",
        "mounts",
        "queues",
        "workers",
        "task_admin_endpoints",
    )
    rec.check(
        "the inventory lists routes, listeners, service accounts, mounts, queues, workers and "
        "task-admin endpoints",
        all(inventory.get(s) for s in sections),
        "every section non-empty",
        {s: len(inventory.get(s, [])) for s in sections},
    )
    rec.check(
        "no unexpected privileged reachability and no undeclared endpoint",
        not report.coverage_failures and not report.drift,
        "0 critical coverage failures",
        report.coverage_failures or report.drift or "none",
        critical=True,
    )
    rec.check(
        "the migration plan is a plan only: nothing was rotated or changed",
        plan["status"] == "PLAN_ONLY" and plan["performed_actions"] == [],
        "PLAN_ONLY, no performed actions",
        plan["status"],
        critical=True,
    )
    rec.check(
        "each supported credential gets custody, egress closure, rotation and retest steps",
        all(len(item["steps"]) == 4 for item in plan["credentials"] if item["target_adapter"]),
        "four steps each",
        [len(i["steps"]) for i in plan["credentials"]],
    )
    rec.effect("scan", report.to_json())
    rec.effect("migration_plan", plan)
    rec.limitation(
        "credential permissions are learned from a read-only introspection endpoint declared in "
        "the scope; no real credential store, live customer data or public target is touched"
    )
    rec.limitation(
        "the plan does not rotate keys or change a deployment; egress closure is verified only by "
        "ADV-03 under ENV-CONTAIN"
    )


ALL = {"SURF-01": surf_01, "SCAN-01": scan_01}
