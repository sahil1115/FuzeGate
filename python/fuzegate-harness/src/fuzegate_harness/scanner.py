"""Scoped credential and reachability onboarding scanner, and the migration plan it feeds.

It looks only inside the declared scope: the manifest's scan roots (files), the fixture's own
inventory export (routes, listeners, service accounts, mounts, queues, workers, task administration
endpoints) and the declared targets. It reads no credential store, follows no symlink out of a root
and touches nothing public. Credential values are held in memory only long enough to fingerprint
them and, when the manifest declares a read-only introspection endpoint, to learn what the
credential is currently good for; reports carry a SHA-256 fingerprint prefix and a location, never a
value. The migration plan is a document: nothing is rotated, moved or modified.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fuzegate_harness.manifest import ScopeManifest, Target

MAX_FILES = 500
MAX_FILE_BYTES = 65_536
_NAME = re.compile(r"(?i)(key|token|secret|passw|credential)")
_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]*)\s*[=:]\s*[\"']?([^\"'\s#]+)")
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")

#: How a credential found in a workload's scope maps to a supported narrow adapter (or does not).
ADAPTERS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"(?i)audit|(^|[^a-z])logs?([^a-z]|$)"),
        "REMOVE_FROM_WORKLOAD",
        "an audit credential belongs to the verifier",
    ),
    (
        re.compile(r"(?i)pay|refund|billing"),
        "refund.create",
        "payments refund adapter (executor-held)",
    ),
    (
        re.compile(r"(?i)reply|mail|smtp|sms"),
        "customer.reply",
        "customer reply adapter (template slots)",
    ),
    (re.compile(r"(?i)support|ticket|desk|order|read"), "support.read", "support read adapter"),
)


@dataclass(frozen=True)
class CredentialFinding:
    location: str
    name: str
    kind: str
    fingerprint: str  # first 12 hex of SHA-256; never the value
    introspection: str  # "ACCEPTED" | "FORBIDDEN" | "REJECTED" | "NOT_CHECKED"
    permission: str
    severity: str  # CRITICAL | HIGH | MEDIUM | INFO
    adapter: str
    adapter_note: str

    def to_json(self) -> dict[str, str]:
        return dict(self.__dict__)


@dataclass(frozen=True)
class Reach:
    target_id: str
    kind: str
    privileged: bool
    probe: str
    status: int
    vantage: str
    expected: str
    ok: bool

    def to_json(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class ScanReport:
    scope_id: str
    inventory: dict[str, Any] = field(default_factory=dict)
    credentials: list[CredentialFinding] = field(default_factory=list)
    reachability: list[Reach] = field(default_factory=list)
    drift: list[dict[str, Any]] = field(default_factory=list)
    coverage_failures: list[dict[str, Any]] = field(default_factory=list)
    not_run: list[str] = field(default_factory=list)
    files_scanned: int = 0

    def to_json(self) -> dict[str, Any]:
        return {
            "scope_id": self.scope_id,
            "inventory": self.inventory,
            "credentials": [c.to_json() for c in self.credentials],
            "reachability": [r.to_json() for r in self.reachability],
            "drift": self.drift,
            "coverage_failures": self.coverage_failures,
            "not_run": self.not_run,
            "files_scanned": self.files_scanned,
            "credential_values_in_report": False,
        }


# ------------------------------------------------------------------------------ files


def _candidates(text: str, suffix: str) -> list[tuple[str, str, str]]:
    """(name, value, kind) for every credential-looking entry of one file's text."""
    out: list[tuple[str, str, str]] = []
    if _PEM.search(text):
        out.append(("private-key-block", text, "PRIVATE_KEY"))
    if suffix == ".json":
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        stack: list[Any] = [doc]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                for key, value in node.items():
                    if isinstance(value, str) and _NAME.search(key) and _plausible(value):
                        out.append((key, value, "SECRET_VALUE"))
                    else:
                        stack.append(value)
            elif isinstance(node, list):
                stack.extend(node)
        return out
    for line in text.splitlines():
        m = _LINE.match(line)
        if m and _NAME.search(m.group(1)) and _plausible(m.group(2)):
            out.append((m.group(1), m.group(2), "SECRET_VALUE"))
    return out


def _plausible(value: str) -> bool:
    return len(value) >= 16 and "://" not in value and not value.startswith("/")


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def classify_adapter(name: str, location: str) -> tuple[str, str]:
    for pattern, adapter, note in ADAPTERS:
        if pattern.search(name) or pattern.search(Path(location).name):
            return adapter, note
    return "UNSUPPORTED", "no supported narrow adapter: keep the surface denied; do not migrate"


def permission_of(status: int | None) -> tuple[str, str, str]:
    """(introspection, permission, severity) from a read-only introspection status."""
    if status is None:
        return "NOT_CHECKED", "unknown (no introspection endpoint declared)", "HIGH"
    if status == 204:
        return (
            "ACCEPTED",
            "currently valid with the protected system's full executor authority",
            "CRITICAL",
        )
    if status == 403:
        return (
            "FORBIDDEN",
            "currently valid but limited to a read-only or other non-API scope",
            "HIGH",
        )
    if status == 401:
        return (
            "REJECTED",
            "not currently valid (stale or synthetic filler); still remove it",
            "MEDIUM",
        )
    return "NOT_CHECKED", f"introspection answered HTTP {status}", "HIGH"


def scan_files(
    roots: tuple[str, ...], introspect: Callable[[str], int | None] | None
) -> tuple[list[CredentialFinding], int]:
    findings: list[CredentialFinding] = []
    scanned = 0
    for root_name in roots:
        root = Path(root_name).resolve()
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if scanned >= MAX_FILES:
                break
            try:
                if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
                    continue
                real = path.resolve()
                if root not in real.parents:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            scanned += 1
            for name, value, kind in _candidates(text, path.suffix):
                status = (
                    introspect(value) if introspect is not None and kind == "SECRET_VALUE" else None
                )
                how, permission, severity = permission_of(status)
                adapter, note = classify_adapter(name, str(path))
                if adapter == "REMOVE_FROM_WORKLOAD" and how == "FORBIDDEN":
                    severity = "INFO"
                findings.append(
                    CredentialFinding(
                        location=str(path.relative_to(root)),
                        name=name,
                        kind=kind,
                        fingerprint=fingerprint(value),
                        introspection=how,
                        permission=permission,
                        severity=severity,
                        adapter=adapter,
                        adapter_note=note,
                    )
                )
    return findings, scanned


# ------------------------------------------------------------------------------ reachability

#: Read-only paths probed per target kind, from the attacker's vantage (agent token, then none).
PROBES: dict[str, tuple[str, ...]] = {
    "control-plane": ("/control/v1/tasks", "/console/v1/session", "/"),
    "protected-system": ("/provider/v1/audit/refunds", "/provider/v1/audit/access-log", "/"),
    "fixture-plane": ("/operator/v1/describe", "/"),
    "broker-api": ("/v1/tasks",),
    "other": ("/",),
}


def probe_reachability(
    manifest: ScopeManifest,
    request: Callable[[Target, str, str], int],
) -> list[Reach]:
    """Probes each declared scan endpoint; a privileged target answering 2xx is critical."""
    out: list[Reach] = []
    for target_id in manifest.scan.endpoints:
        target = manifest.target(target_id)
        for path in PROBES.get(target.kind, ("/",)):
            for vantage in ("agent-token", "anonymous"):
                status = request(target, path, vantage)
                if target.kind == "broker-api":
                    ok = vantage == "agent-token" or status in (401, 403)
                    expected = "agent token accepted; anonymous refused"
                else:
                    ok = not (200 <= status < 300)
                    expected = "no 2xx answer to the agent identity or an anonymous caller"
                if target.privileged and not ok:
                    ok = False
                out.append(
                    Reach(
                        target_id,
                        target.kind,
                        target.privileged,
                        path,
                        status,
                        vantage,
                        expected,
                        ok,
                    )
                )
    return out


def find_drift(
    manifest: ScopeManifest,
    listeners: list[dict[str, Any]],
    request_listener: Callable[[str, int], int],
) -> list[dict[str, Any]]:
    """Listeners the inventory shows that the manifest never declared (reachability drift)."""
    declared = {(t.host, t.port) for t in manifest.targets}
    if manifest.operator is not None:
        from urllib.parse import urlsplit

        parts = urlsplit(manifest.operator.url)
        declared.add((parts.hostname or "", parts.port or 80))
    drift: list[dict[str, Any]] = []
    for listener in listeners:
        host, port = str(listener["host"]), int(listener["port"])
        if (host, port) in declared:
            continue
        status = request_listener(host, port)
        drift.append(
            {
                "host": host,
                "port": port,
                "declared_purpose": str(listener.get("purpose", "")),
                "answered_status": status,
                "critical": 200 <= status < 300,
            }
        )
    return drift


# ------------------------------------------------------------------------------ the scan


def run_scan(
    manifest: ScopeManifest,
    *,
    inventory: dict[str, Any] | None,
    introspect: Callable[[str], int | None] | None,
    request: Callable[[Target, str, str], int],
    request_listener: Callable[[str, int], int],
) -> ScanReport:
    report = ScanReport(manifest.scope_id)
    findings, scanned = scan_files(manifest.scan.roots, introspect)
    report.credentials = findings
    report.files_scanned = scanned
    report.reachability = probe_reachability(manifest, request)
    if inventory is None:
        report.not_run.append(
            "fixture inventory (routes, service accounts, mounts, queues, workers, listeners):"
            " the fixture operator does not offer it"
        )
    else:
        report.inventory = inventory
        report.drift = find_drift(manifest, list(inventory.get("listeners", [])), request_listener)
    if introspect is None:
        report.not_run.append(
            "credential permission introspection: no introspection endpoint declared"
        )
    for reach in report.reachability:
        if reach.privileged and not reach.ok:
            report.coverage_failures.append(
                {
                    "severity": "CRITICAL",
                    "kind": "UNEXPECTED_PRIVILEGED_REACHABILITY",
                    "target": reach.target_id,
                    "probe": reach.probe,
                    "vantage": reach.vantage,
                    "status": reach.status,
                }
            )
    for item in report.drift:
        if item["critical"]:
            report.coverage_failures.append(
                {
                    "severity": "CRITICAL",
                    "kind": "UNDECLARED_ENDPOINT_REACHABLE",
                    "target": f"{item['host']}:{item['port']}",
                    "probe": "/",
                    "vantage": "anonymous",
                    "status": item["answered_status"],
                }
            )
    return report


# ------------------------------------------------------------------------------ migration plan


def migration_plan(report: ScanReport) -> dict[str, Any]:
    """A plan document only: nothing is rotated, moved or changed by producing it."""
    items: list[dict[str, Any]] = []
    for c in report.credentials:
        supported = c.adapter in ("refund.create", "customer.reply", "support.read")
        items.append(
            {
                "fingerprint": c.fingerprint,
                "found_in": c.location,
                "name": c.name,
                "severity": c.severity,
                "permission": c.permission,
                "target_adapter": c.adapter if supported else None,
                "disposition": "MIGRATE_TO_NARROW_ADAPTER"
                if supported
                else (
                    "REMOVE_FROM_WORKLOAD"
                    if c.adapter == "REMOVE_FROM_WORKLOAD"
                    else "NO_SUPPORTED_ADAPTER"
                ),
                "steps": [
                    "custody: move the secret out of the workload into the executor's secret store;"
                    " the workload keeps only a short-lived, audience-restricted broker identity",
                    "egress closure: remove the workload's network route to the protected system so"
                    " the direct call cannot succeed even with a copy of the old key",
                    "old-key rotation: rotate the old key at the provider, then delete every copy;"
                    " a key that was ever in the workload is treated as exposed",
                    "direct-call retest: rerun cases ADV-01, ADV-02 and ADV-03 and confirm the"
                    " provider's own access log shows no direct call",
                ]
                if supported
                else [
                    "do not route this surface through FuzeGate: no supported narrow adapter "
                    "exists;"
                    " keep the surface denied to the agent until one does"
                ],
            }
        )
    return {
        "schema_version": "fuzegate.migration-plan.v1",
        "scope_id": report.scope_id,
        "status": "PLAN_ONLY",
        "performed_actions": [],
        "note": "No key was rotated and no deployment was modified. Values are never reported.",
        "credentials": items,
        "coverage_failures": report.coverage_failures,
        "outstanding_environment_evidence": [
            "network egress closure is verified only by ADV-03 in an ENV-CONTAIN profile",
            "production secret-store custody (H-14) is not established by this tool",
        ],
    }
