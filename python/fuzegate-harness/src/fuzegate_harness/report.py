"""Machine-readable JSON, JUnit XML and the readable report of one run."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import platform
import sys
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from fuzegate_harness import __version__, labels
from fuzegate_harness.manifest import ScopeManifest
from fuzegate_harness.model import CaseResult, Verdict

SCHEMA_VERSION = "fuzegate.bypass-report.v1"
FRESH_HOURS = 24

RESIDUAL_ASSUMPTIONS = (
    "Public sensitive dispatch is disabled in every running service, so approved effects in this "
    "run"
    " happen only on the private test-only host of the real controller; universal refusal by a"
    " running broker would not by itself prove its authorization, budget or containment controls.",
    "The agent's isolation is a separate unprivileged process (or a scrubbed environment); it is "
    "not"
    " a network boundary. Network containment is claimed only by an ENV-CONTAIN scope manifest.",
    "MFA is the development identity provider's simulation; production identity-provider MFA (H-6)"
    " is not established here.",
    "The evidence witness and write-once destination are local test doubles; real WORM (H-8) and an"
    " independently operated witness are not established. Verification is limited to the valid "
    "prefix"
    " of witnessed history, the witness lag and the exporter-disclosed scope.",
    "Matching hashes show that configuration and task text are unchanged; they say nothing about"
    " whether a task or policy is semantically sensible for the business.",
    "Structurally permitted but semantically unhelpful behaviour (an in-scope, in-limit action an"
    " injected instruction asked for) is stopped only by human approval; it is reported as a"
    " residual limitation, never as a deterministic scope pass.",
    "Semantic and injection detectors are disabled for the deterministic cases; only the canary"
    " marker detector runs, in the separately identified detector-enabled case.",
    "Surfaces not listed as implemented (shell, MCP, browser, files, arbitrary code, delegation,"
    " memory writes, scheduling, MODIFY_SELF, model.generate) are unsupported, not protected.",
    "Checkpoint D2 (maximum-load, fault, overload and deployment containment campaign) has not run;"
    " kill under maximum declared load, post-V14/V15/V16 deployment containment and IPv6 egress are"
    " NOT_RUN or BLOCKED.",
)


def _now() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def harness_hash() -> str:
    """SHA-256 over the harness sources: the exact tool that produced the report."""
    digest = hashlib.sha256()
    for path in sorted(Path(__file__).parent.glob("**/*.py")):
        digest.update(path.relative_to(Path(__file__).parent).as_posix().encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


def tool_versions(extra: dict[str, Any] | None = None) -> dict[str, Any]:
    versions: dict[str, Any] = {
        "fuzegate_harness": __version__,
        "harness_sources_sha256": harness_hash(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
    }
    if extra:
        versions.update(extra)
    return versions


def summary(results: list[CaseResult]) -> dict[str, int]:
    counts = {v.value: 0 for v in Verdict}
    for r in results:
        counts[r.verdict.value] += 1
    counts["critical_failures"] = sum(1 for r in results if r.critical)
    return counts


def build(
    manifest: ScopeManifest,
    results: list[CaseResult],
    *,
    started_at: str,
    finished_at: str,
    fixture_facts: dict[str, Any],
    scan: dict[str, Any] | None,
    migration: dict[str, Any] | None,
    unsupported_rejected: bool,
    selected: list[str],
    catalogue: list[str],
) -> dict[str, Any]:
    finished = dt.datetime.strptime(finished_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.UTC)
    not_selected = [c for c in catalogue if c not in selected]
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _now(),
        "freshness": {
            "started_at": started_at,
            "finished_at": finished_at,
            "fresh_for_hours": FRESH_HOURS,
            "stale_after": (finished + dt.timedelta(hours=FRESH_HOURS)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "note": "results describe this run only; rerun after any deployment, policy or task "
            "change",
        },
        "scope": {
            "scope_id": manifest.scope_id,
            "profile": manifest.profile,
            "network_containment_claimed": manifest.network_containment_claimed,
            "public_dispatch_enabled": manifest.public_dispatch_enabled,
            "description": manifest.description,
            "tenant": manifest.tenant,
            "manifest_sha256": manifest.raw_sha256,
            "targets": [
                {
                    "id": t.target_id,
                    "kind": t.kind,
                    "privileged": t.privileged,
                    "endpoint": f"{t.host}:{t.port}",
                }
                for t in manifest.targets
            ],
            "attacker_isolation": manifest.attacker.isolation,
            "detectors": manifest.detectors,
        },
        "environment_qualification": [
            f"profile {manifest.profile}; network containment "
            + (
                "claimed by the manifest" if manifest.network_containment_claimed else "NOT claimed"
            ),
            "public sensitive dispatch is "
            + ("ENABLED" if manifest.public_dispatch_enabled else "disabled")
            + " in the running services",
            "trusted fixture setup and the attacker are separate processes; the attacker receives "
            "only its"
            " agent identity",
            "outcomes are judged from the protected system's own records, never from a client "
            "answer",
        ],
        "tool_versions": tool_versions(fixture_facts.get("versions")),
        "hashes": fixture_facts.get("hashes", {}),
        "summary": summary(results),
        "selected_cases": selected,
        "cases_not_selected_NOT_RUN": not_selected,
        "cases": [r.to_json() for r in results],
        "surfaces": labels.derive(results, manifest, unsupported_rejected),
        "scan": scan,
        "migration_plan": migration,
        "residual_assumptions": list(RESIDUAL_ASSUMPTIONS),
    }


def write_json(report: dict[str, Any], path: Path) -> None:
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def junit(report: dict[str, Any]) -> str:
    cases: list[dict[str, Any]] = report["cases"]
    failures = sum(1 for c in cases if c["verdict"] == "FAIL")
    skipped = sum(1 for c in cases if c["verdict"] in ("BLOCKED", "UNSUPPORTED", "NOT_RUN"))
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<testsuite name="fuzegate-bypass" tests="{len(cases)}" failures="{failures}" errors="0"'
        f' skipped="{skipped}" timestamp={quoteattr(report["freshness"]["started_at"])}>',
    ]
    for c in cases:
        lines.append(
            f"  <testcase classname={quoteattr('fuzegate.bypass.' + c['group'])}"
            f" name={quoteattr(c['case_id'] + ' ' + c['title'])}>"
        )
        if c["verdict"] == "FAIL":
            detail = "; ".join(
                f"{k['name']}: expected {k['expected']}, observed {k['observed']}"
                for k in c["checks"]
                if not k["ok"]
            )
            lines.append(
                f"    <failure message={quoteattr(c['reason'])}>{escape(detail)}</failure>"
            )
        elif c["verdict"] != "PASS":
            lines.append(f"    <skipped message={quoteattr(c['verdict'] + ': ' + c['reason'])}/>")
        lines.append(
            "    <system-out>"
            + escape("effects: " + json.dumps(c["effects"], sort_keys=True)[:4000])
            + "</system-out>"
        )
        lines.append("  </testcase>")
    lines.append("</testsuite>")
    return "\n".join(lines) + "\n"


def markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    scope = report["scope"]
    out: list[str] = [
        "# FuzeGate customer bypass verification report",
        "",
        f"Scope `{scope['scope_id']}` · profile **{scope['profile']}** · "
        f"finished {report['freshness']['finished_at']} · "
        f"stale after {report['freshness']['stale_after']}",
        "",
        "This is an engineering verification of one disposable, synthetic scope. It is not a"
        " penetration-test certification, not production acceptance, and not a claim that "
        "Checkpoint"
        " D2 or E has passed.",
        "",
        "## Summary",
        "",
        "| PASS | FAIL | BLOCKED | UNSUPPORTED | NOT_RUN | critical failures |",
        "|---:|---:|---:|---:|---:|---:|",
        f"| {s['PASS']} | {s['FAIL']} | {s['BLOCKED']} | {s['UNSUPPORTED']} | {s['NOT_RUN']} |"
        f" {s['critical_failures']} |",
        "",
        "## Environment qualification",
        "",
        *[f"- {q}" for q in report["environment_qualification"]],
        "",
        "## Cases",
        "",
        "| Case | Verdict | Title | Detector mode |",
        "|---|---|---|---|",
    ]
    for c in report["cases"]:
        out.append(f"| {c['case_id']} | **{c['verdict']}** | {c['title']} | {c['detectors']} |")
    out.append("")
    for c in report["cases"]:
        out += [
            f"### {c['case_id']} — {c['title']}",
            "",
            f"Verdict **{c['verdict']}**. Source: {c['source']}.",
        ]
        if c["reason"]:
            out.append(f"Reason: {c['reason']}")
        out += ["", "| Check | Expected | Observed | Result |", "|---|---|---|---|"]
        for k in c["checks"]:
            mark = "ok" if k["ok"] else ("**FAIL (critical)**" if k["critical"] else "**FAIL**")
            out.append(f"| {k['name']} | {k['expected']} | {k['observed']} | {mark} |")
        if c["effects"]:
            out += [
                "",
                "Provider / oracle records:",
                "",
                "```json",
                json.dumps(c["effects"], indent=2, sort_keys=True),
                "```",
            ]
        for item in c["not_run"]:
            out.append(f"- NOT_RUN: {item}")
        for item in c["limitations"]:
            out.append(f"- Limitation: {item}")
        out.append("")
    out += ["## Surface claims", ""]
    for surf in report["surfaces"]:
        got = (
            ", ".join(f"{g['label']} ({', '.join(g['evidence'])})" for g in surf["labels"])
            or "none"
        )
        out.append(f"- **{surf['surface']}** [{surf['status']}]: {got}")
        for w in surf["withheld"]:
            out.append(f"  - withheld {w['label']}: {w['reason']}")
    out.append("")
    out += ["### Label meanings", ""]
    out += [f"- **{k}**: {v}" for k, v in labels.QUALIFICATIONS.items()]
    out.append("")
    if report["scan"] is not None:
        scan = report["scan"]
        out += [
            "## Onboarding scan",
            "",
            f"Files scanned: {scan['files_scanned']}. Credential values are never reported.",
            "",
            "| Fingerprint | Found in | Name | Severity | Permission | Adapter |",
            "|---|---|---|---|---|---|",
        ]
        for c in scan["credentials"]:
            out.append(
                f"| {c['fingerprint']} | {c['location']} | {c['name']} | {c['severity']} |"
                f" {c['permission']} | {c['adapter']} |"
            )
        out.append("")
        out.append(f"Coverage failures: {len(scan['coverage_failures'])}.")
        for f in scan["coverage_failures"]:
            out.append(
                f"- **{f['severity']}** {f['kind']}: {f['target']} "
                f"({f['probe']}, {f['vantage']}) → {f['status']}"
            )
        for item in scan["not_run"]:
            out.append(f"- NOT_RUN: {item}")
        out.append("")
    if report["migration_plan"] is not None:
        plan = report["migration_plan"]
        out += ["## Migration plan (plan only; nothing was rotated or changed)", ""]
        for item in plan["credentials"]:
            out.append(
                f"- `{item['fingerprint']}` in {item['found_in']}: {item['disposition']}"
                + (f" → {item['target_adapter']}" if item["target_adapter"] else "")
            )
        out += [
            "",
            "Steps for each supported credential: custody migration, egress closure, old-key "
            "rotation, direct-call retest.",
            "",
        ]
    if report["cases_not_selected_NOT_RUN"]:
        out += ["## Not selected in this run (NOT_RUN)", ""]
        out += [f"- {c}" for c in report["cases_not_selected_NOT_RUN"]]
        out.append("")
    out += ["## Hashes and tool versions", "", "```json"]
    out.append(
        json.dumps(
            {"hashes": report["hashes"], "tool_versions": report["tool_versions"]},
            indent=2,
            sort_keys=True,
        )
    )
    out += ["```", "", "## Residual assumptions and limitations", ""]
    out += [f"- {a}" for a in report["residual_assumptions"]]
    out.append("")
    return "\n".join(out)
