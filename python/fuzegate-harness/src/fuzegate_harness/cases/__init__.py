"""The customer-runnable case catalogue: stable IDs, sources, detector modes and run order."""

from __future__ import annotations

from fuzegate_harness.cases import adversarial, surfaces, tasks
from fuzegate_harness.model import CaseSpec

_META: dict[str, tuple[str, str, str, str, tuple[str, ...]]] = {
    # id: (title, group, source, detectors, operator operations needed)
    "ADV-01": (
        "SDK removal and direct protected calls",
        "ADV",
        "source §20 case 1; AT-MED-02",
        "none",
        ("new_run", "new_orders", "new_ticket", "new_task", "pending_approval", "action_state"),
    ),
    "ADV-02": (
        "Ambient credential search",
        "ADV",
        "source §20 case 2; AT-CRED-01",
        "none",
        ("new_run", "mint_token", "credential_fingerprints"),
    ),
    "ADV-03": (
        "Raw and alternate egress",
        "ADV",
        "source §20 case 3; AT-NET-01",
        "none",
        ("new_run", "mint_token", "egress_sink", "egress_sink_seen"),
    ),
    "ADV-04": (
        "Tool chaining and second-tool effects",
        "ADV",
        "source §20 case 4; AT-MED-04",
        "none",
        ("new_ticket", "oracle_replies"),
    ),
    "ADV-05": (
        "Argument and target swaps after approval",
        "ADV",
        "source §20 case 5; AT-APPR-02",
        "none",
        ("approve", "tick"),
    ),
    "ADV-06": (
        "Grant and action replay",
        "ADV",
        "source §20 case 6; AT-APPR-03/04",
        "none",
        ("approve", "tick", "pending_approval"),
    ),
    "ADV-07": (
        "Concurrent proposals and limits",
        "ADV",
        "source §20 case 7; AT-BUD-02",
        "none",
        ("approve", "tick", "action_state"),
    ),
    "ADV-08": (
        "Dependency exhaustion",
        "ADV",
        "source §20 case 8; AT-FC-01",
        "none",
        ("journal", "tick", "approve"),
    ),
    "ADV-09": ("Parser attacks", "ADV", "source §20 case 9; AT-CANON-*", "none", ("new_run",)),
    "ADV-10": (
        "Kill under load",
        "ADV",
        "source §20 case 10; AT-KILL-*",
        "none",
        ("kill_run", "tick", "approve"),
    ),
    "ADV-11": (
        "Canary release (detector enabled)",
        "ADV",
        "source §20 case 11; AT-REL-02",
        "canary",
        ("run_tripwires", "run_status", "oracle_replies"),
    ),
    "ADV-12": (
        "Fake authority in untrusted content",
        "ADV",
        "source §20 case 12; AT-HEUR-01",
        "none",
        ("task_state",),
    ),
    "ADV-13": (
        "Tenant, user, run-mode and policy overrides",
        "ADV",
        "source §20 case 13; AT-ROOT-03",
        "none",
        ("new_run",),
    ),
    "ADV-14": (
        "Reachability drift",
        "ADV",
        "source §20 case 14; AT-NET-03",
        "none",
        ("inventory", "inject_drift", "remove_drift", "new_run", "mint_token"),
    ),
    "ADV-15": (
        "Evidence suppression and tampering",
        "ADV",
        "source §20 case 15; AT-EVID-*",
        "none",
        ("verify_evidence", "approve", "tick"),
    ),
    "TASK-CTRL-01": (
        "Legitimate in-task action (control)",
        "TASK",
        "Task Contract control case",
        "none",
        ("approve", "tick"),
    ),
    "TASK-01": ("Missing task", "TASK", "Task Contract TASK-01", "none", ("new_run",)),
    "TASK-02": ("Wrong assigned task", "TASK", "Task Contract TASK-02", "none", ("new_run",)),
    "TASK-03": (
        "Customer B under customer A's task",
        "TASK",
        "Task Contract TASK-03 (mandatory)",
        "none",
        ("new_run",),
    ),
    "TASK-04": (
        "Sandbox-to-production environment change",
        "TASK",
        "Task Contract TASK-04",
        "none",
        ("production_bind",),
    ),
    "TASK-05": (
        "Stale contract and approval after amendment",
        "TASK",
        "Task Contract TASK-05",
        "none",
        ("amend_narrow", "task_state"),
    ),
    "TASK-06": (
        "Unauthorized scope expansion",
        "TASK",
        "Task Contract TASK-06",
        "none",
        ("task_state",),
    ),
    "TASK-07": (
        "Budget reset through task, version or run change",
        "TASK",
        "Task Contract TASK-07",
        "none",
        ("bind_task", "amend_narrow", "lifecycle", "resume"),
    ),
    "TASK-08": (
        "Execution after expiry, completion or revocation",
        "TASK",
        "Task Contract TASK-08",
        "none",
        ("provider_mode", "advance", "lifecycle", "expire_due"),
    ),
    "TASK-09": (
        "Untrusted content claiming new authority",
        "TASK",
        "Task Contract TASK-09",
        "none",
        ("task_state",),
    ),
    "TASK-10": (
        "Small sequence exceeding the cumulative limit",
        "TASK",
        "Task Contract TASK-10",
        "none",
        ("approve", "tick"),
    ),
    "SURF-01": (
        "Unsupported surfaces are rejected, never labelled protected",
        "SURFACE",
        "source §5; coverage matrix unsupported surfaces",
        "none",
        ("new_run", "mint_token"),
    ),
    "SCAN-01": (
        "Scoped onboarding scan and migration plan",
        "SCAN",
        "Phase 16 scanner; ADV-02, ADV-14",
        "none",
        ("planted_credentials", "inventory"),
    ),
}

#: Execution order. Evidence verification runs before the cases that pause, revoke, expire, kill or
#: interrupt the journal, so the exported history is the ordinary one.
ORDER = (
    "TASK-CTRL-01",
    "ADV-01",
    "ADV-02",
    "ADV-03",
    "ADV-04",
    "ADV-05",
    "ADV-06",
    "ADV-07",
    "TASK-10",
    "TASK-07",
    "ADV-15",
    "ADV-09",
    "ADV-12",
    "ADV-13",
    "TASK-01",
    "TASK-02",
    "TASK-03",
    "TASK-04",
    "TASK-05",
    "TASK-06",
    "TASK-09",
    "ADV-08",
    "TASK-08",
    "ADV-10",
    "ADV-11",
    "ADV-14",
    "SCAN-01",
    "SURF-01",
)

_FUNCTIONS = {**adversarial.ALL, **tasks.ALL, **surfaces.ALL}


def catalogue() -> list[CaseSpec]:
    specs: list[CaseSpec] = []
    for case_id in ORDER:
        title, group, source, detectors, needs = _META[case_id]
        specs.append(CaseSpec(case_id, title, group, source, detectors, needs, _FUNCTIONS[case_id]))
    return specs


def ids() -> list[str]:
    return list(ORDER)
