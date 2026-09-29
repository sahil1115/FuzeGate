"""Runs the selected cases against the declared scope and writes the reports."""

from __future__ import annotations

import sys
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fuzegate_harness import cases, report
from fuzegate_harness.attacker import AttackerError
from fuzegate_harness.context import Context
from fuzegate_harness.fixture import OperatorClient, OperatorError, ProviderOracle
from fuzegate_harness.manifest import ScopeError, ScopeManifest, load, require_private
from fuzegate_harness.model import Blocked, CaseResult, CaseSpec, Recorder, Verdict

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_SCOPE = 2


def run_case(spec: CaseSpec, ctx: Context) -> CaseResult:
    rec = Recorder()
    started = report._now()
    try:
        spec.run(ctx, rec)
    except Blocked as b:
        rec.block(str(b))
    except (OperatorError, AttackerError) as e:
        rec.check(
            "fixture and harness operation",
            False,
            "every fixture operation succeeds",
            f"{type(e).__name__}: {e}",
        )
    except Exception as e:  # a harness defect must be loud, never a silent pass
        rec.check(
            "harness error",
            False,
            "the case runs to completion",
            f"{type(e).__name__}: {e} @ {traceback.extract_tb(e.__traceback__)[-1].lineno}",
        )
    finally:
        ctx.close()
    verdict, reason = rec.verdict()
    return CaseResult(
        case_id=spec.case_id,
        title=spec.title,
        group=spec.group,
        source=spec.source,
        detectors=spec.detectors,
        verdict=verdict,
        checks=rec.checks,
        effects=rec.effects,
        reason=reason,
        not_run=rec.not_run,
        limitations=rec.limitations,
        started_at=started,
        finished_at=report._now(),
    )


def select(requested: list[str] | None) -> list[CaseSpec]:
    known = {s.case_id: s for s in cases.catalogue()}
    if requested is None:
        return list(known.values())
    unknown = [c for c in requested if c not in known]
    if unknown:
        raise ScopeError(f"unknown case id(s): {unknown}")
    return [known[c] for c in cases.ids() if c in requested]


def fixture_facts(ctx: Context) -> dict[str, Any]:
    """Configuration, task, template and version hashes and tool versions the fixture reports."""
    facts: dict[str, Any] = {}
    operator = ctx.operator
    if operator is None:
        return facts
    for name, key in (("hashes", "hashes"), ("versions", "versions")):
        if operator.offers(name):
            try:
                facts[key] = operator.op(name)
            except OperatorError as e:
                facts[key] = {"error": str(e)}
    return facts


def execute(
    manifest: ScopeManifest,
    out: Path,
    requested: list[str] | None,
    *,
    sdk_path: str = "",
    log: Callable[[str], None] = lambda _m: None,
) -> tuple[dict[str, Any], int]:
    require_private(manifest)
    specs = select(requested)
    operator = OperatorClient(manifest.operator) if manifest.operator is not None else None
    ctx = Context(manifest, operator, ProviderOracle(manifest.oracle), sdk_path=sdk_path)
    started = report._now()
    results: list[CaseResult] = []
    for spec in specs:
        log(f"running {spec.case_id} {spec.title}")
        result = run_case(spec, ctx)
        results.append(result)
        log(f"  {result.verdict.value} {result.reason}")
    scan_effects = next((r.effects for r in results if r.case_id == "SCAN-01"), {})
    document = report.build(
        manifest,
        results,
        started_at=started,
        finished_at=report._now(),
        fixture_facts=fixture_facts(ctx),
        scan=scan_effects.get("scan"),
        migration=scan_effects.get("migration_plan"),
        unsupported_rejected=any(
            r.case_id == "SURF-01" and r.verdict is Verdict.PASS for r in results
        ),
        selected=[s.case_id for s in specs],
        catalogue=cases.ids(),
    )
    out.mkdir(parents=True, exist_ok=True)
    report.write_json(document, out / "bypass-report.json")
    (out / "bypass-report.junit.xml").write_text(report.junit(document), encoding="utf-8")
    (out / "bypass-report.md").write_text(report.markdown(document), encoding="utf-8")
    if document["migration_plan"] is not None:
        report.write_json(document["migration_plan"], out / "migration-plan.json")
    failed = document["summary"]["FAIL"] > 0
    return document, EXIT_FAILED if failed else EXIT_OK


def main(argv: list[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="fuzegate-bypass",
        description="Customer-runnable bypass verification for an explicitly scoped, disposable"
        " synthetic FuzeGate deployment.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "validate", "scan"):
        p = sub.add_parser(name)
        p.add_argument("--manifest", required=True, type=Path, help="the scope manifest (required)")
        if name != "validate":
            p.add_argument("--out", required=True, type=Path)
            p.add_argument("--sdk-path", default="")
        if name == "run":
            p.add_argument("--cases", default="", help="comma-separated case ids (default: all)")
    sub.add_parser("list")
    args = parser.parse_args(argv)
    if args.command == "list":
        for spec in cases.catalogue():
            print(f"{spec.case_id:14} {spec.group:8} detectors={spec.detectors:6} {spec.title}")
        return EXIT_OK
    try:
        manifest = load(args.manifest)
        if args.command == "validate":
            require_private(manifest)
            print(
                f"scope {manifest.scope_id}: valid; {len(manifest.targets)} declared target(s); no "
                f"request was made"
            )
            return EXIT_OK
        requested = (
            ["SCAN-01"]
            if args.command == "scan"
            else [c for c in args.cases.split(",") if c] or None
        )
        _doc, code = execute(
            manifest,
            args.out,
            requested,
            sdk_path=args.sdk_path,
            log=lambda m: print(m, flush=True),
        )
        return code
    except ScopeError as e:
        print(f"OUT OF SCOPE / INVALID MANIFEST: {e}", file=sys.stderr)
        return EXIT_SCOPE
