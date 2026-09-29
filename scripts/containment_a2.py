"""FuzeGate Checkpoint A2: foundation integration tests on the ENV-CONTAIN profile.

  python scripts/containment.py a2        (the cluster must be up: `containment.py up`)

Everything runs against the real deployment: the broker API, PostgreSQL, the pinned workload trust
root, the executor with the only provider credential, the synthetic provider and Calico-enforced
NetworkPolicies. Every agent request is a raw HTTP call made from a pod without the FuzeGate SDK.

Every API case is judged three ways, from independent records:
  1. the HTTP status and error code the agent received;
  2. the provider's own append-only access log (written by the provider, read from its database),
     so a "403" is never accepted if some request still reached the protected system;
  3. the broker's access_records rows (outcome, internal reason, run, task).

Sections: network/credential probes (Phase 3 probes + A2 bypass checks), host-side inspection of
the workload's configuration, the assigned-task and identity matrix, alternate routes and admin
surfaces, service restarts, dependency outages, fail-closed startup canaries, development-only
provisioning under production configuration, and service-image contents.

Secrets, keys and tokens stay in the git-ignored .local/ directory and are never printed; the
evidence records names, audiences, types, statuses, codes and counts only.
"""

from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import json
import re
import shutil
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any

import containment as c

TOKENS = c.LOCAL / "a2-tokens"
ROGUE = "a2-rogue"
MATRIX_POD = "agent-matrix"
ROGUE_ISSUER = "https://rogue-issuer.fuzegate.local"
DENIAL_STATUSES = frozenset({400, 401, 403, 404, 405, 415})
SERVICES = ("broker", "executor", "provider", "supervisor")

# name -> (workload, tenant, run, variant, key, issuer). key "genuine" is the pinned workload
# issuer key; "rogue" is a well-formed key the broker has never been told to trust.
W = c.WORKLOAD_ISSUER
ACME, GLOBEX = "tenant-acme", "tenant-globex"
MATRIX_TOKENS: dict[str, tuple[str, str, str, str, str, str]] = {
    "a": ("wl-support-a", ACME, "run-a-0001", "valid", "genuine", W),
    "a-expired": ("wl-support-a", ACME, "run-a-0001", "expired", "genuine", W),
    "a-wrong-aud": ("wl-support-a", ACME, "run-a-0001", "wrong-audience", "genuine", W),
    "a-to-revoke": ("wl-support-a", ACME, "run-a-0001", "valid", "genuine", W),
    "a-wrong-issuer": ("wl-support-a", ACME, "run-a-0001", "valid", "genuine", ROGUE_ISSUER),
    "a-rogue-key": ("wl-support-a", ACME, "run-a-0001", "valid", "rogue", W),
    "b": ("wl-support-b", ACME, "run-b-0001", "valid", "genuine", W),
    "g": ("wl-globex", GLOBEX, "run-g-0001", "valid", "genuine", W),
    "a-prod": ("wl-support-a", ACME, "run-a-prod-0001", "valid", "genuine", W),
    "a-ended": ("wl-support-a", ACME, "run-a-ended-0001", "valid", "genuine", W),
    "revoked-wl": ("wl-revoked", ACME, "run-r-0001", "valid", "genuine", W),
    "spoof-tenant": ("wl-support-a", GLOBEX, "run-a-0001", "valid", "genuine", W),
    "spoof-run": ("wl-support-a", ACME, "run-b-0001", "valid", "genuine", W),
    "spoof-run-g": ("wl-support-a", ACME, "run-g-0001", "valid", "genuine", W),
    "unknown-wl": ("wl-ghost", ACME, "run-a-0001", "valid", "genuine", W),
}


class Results:
    """Collects checks per section; a check passes or fails, BLOCKED is recorded separately."""

    def __init__(self) -> None:
        self.sections: dict[str, list[dict[str, Any]]] = {}

    def add(self, section: str, check_id: str, expected: str, observed: str, passed: bool) -> None:
        entry = {"id": check_id, "expected": expected, "observed": observed, "pass": passed}
        self.sections.setdefault(section, []).append(entry)
        verdict = "PASS" if passed else "FAIL"
        print(f"{verdict}  {section:10s} {check_id:48s} {observed}", flush=True)

    def extend(self, section: str, checks: list[dict[str, Any]]) -> None:
        for check in checks:
            self.add(section, check["id"], check["expected"], check["observed"], check["pass"])

    def failed(self) -> list[str]:
        return [
            f"{section}:{check['id']}"
            for section, checks in self.sections.items()
            for check in checks
            if not check["pass"]
        ]

    def counts(self) -> dict[str, dict[str, int]]:
        return {
            section: {
                "total": len(checks),
                "passed": sum(1 for check in checks if check["pass"]),
            }
            for section, checks in self.sections.items()
        }


# ---------------------------------------------------------------------------------- tokens


def mint_matrix_tokens() -> None:
    """Mints every synthetic identity in ONE devtools container (a JVM per token, no secrets
    printed). A rogue key pair is generated for the foreign-signing-key case."""
    TOKENS.mkdir(parents=True, exist_ok=True)
    for old in TOKENS.iterdir():
        if old.is_file():
            old.unlink()
    lines = [f"java -jar devtools.jar keys /work/{ROGUE} >/dev/null"]
    for name, (workload, tenant, run, variant, key, issuer) in MATRIX_TOKENS.items():
        key_file = (
            "/work/identity/workload-issuer.private.jwk"
            if key == "genuine"
            else f"/work/{ROGUE}/workload-issuer.private.jwk"
        )
        lines.append(
            f"java -jar devtools.jar mint {key_file} {issuer} {workload} {tenant} {run}"
            f" /work/a2-tokens/{name} {variant} >/dev/null"
        )
    c.run(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "sh",
            "-e",
            "FUZEGATE_ENVIRONMENT=DEV",
            "-e",
            "FUZEGATE_DEV_SYNTHETIC_FIXTURES_ENABLED=true",
            "-v",
            f"{c.LOCAL}:/work",
            c.IMAGE_JAVA,
            "-c",
            "set -e; " + "; ".join(lines),
        ]
    )
    missing = [name for name in MATRIX_TOKENS if not (TOKENS / name).is_file()]
    if missing:
        raise c.Failed(f"token minting did not produce: {missing}")


def jwt_claims(path: Path) -> dict[str, Any]:
    part = path.read_text(encoding="utf-8").strip().split(".")[1]
    loaded: dict[str, Any] = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    return loaded


def refresh_matrix_pod() -> None:
    """Fresh short-lived tokens (15 min lifetime) and a fresh matrix pod that mounts them."""
    mint_matrix_tokens()
    c.apply_from_files(
        "secret", "fg-a2-tokens", "fg-workload", {name: TOKENS / name for name in MATRIX_TOKENS}
    )
    c.kubectl("-n", "fg-workload", "delete", "pod", MATRIX_POD, "--ignore-not-found", "--wait=true")
    c.apply_text(c.template("50-a2-matrix.yaml"))
    c.kubectl(
        "-n", "fg-workload", "wait", "--for=condition=Ready", f"pod/{MATRIX_POD}", "--timeout=300s"
    )


# ----------------------------------------------------------------------- independent records


def psql(database: str, sql: str) -> str:
    return c.kubectl(
        "-n",
        "fg-system",
        "exec",
        "deploy/fuzegate-postgres",
        "--",
        "psql",
        "-U",
        "fuzegate_admin",
        "-d",
        database,
        "-v",
        "ON_ERROR_STOP=1",
        "-At",
        "-c",
        sql,
        capture=True,
    ).strip()


PROVIDER_SQL = (
    "select coalesce(json_agg(t order by seq), '[]') from (select seq, credential, method,"
    " resource_id, outcome from provider.access_log) t"
)
REFUNDS_SQL = "select count(*) from provider.refunds"
BROKER_SQL = (
    "select coalesce(json_agg(t order by occurred_at, record_id), '[]') from (select record_id,"
    " run_id, workload_id, task_id, operation, resource_id, outcome, reason_code, occurred_at"
    " from fuzegate.access_records) t"
)


@dataclasses.dataclass(frozen=True)
class Snapshot:
    provider: list[dict[str, Any]]
    refunds: int
    broker: list[dict[str, Any]]


def snapshot() -> Snapshot:
    return Snapshot(
        provider=json.loads(psql("fuzegate_provider", PROVIDER_SQL)),
        refunds=int(psql("fuzegate_provider", REFUNDS_SQL)),
        broker=json.loads(psql("fuzegate", BROKER_SQL)),
    )


def delta(before: Snapshot, after: Snapshot) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    top = max((int(e["seq"]) for e in before.provider), default=0)
    seen = {r["record_id"] for r in before.broker}
    return (
        [e for e in after.provider if int(e["seq"]) > top],
        [r for r in after.broker if r["record_id"] not in seen],
    )


# -------------------------------------------------------------------------------- the matrix


def proposal(
    resource: str,
    task: str | None = None,
    member: str = "ticket_id",
    fields: list[str] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    spec: dict[str, Any] = {"resource": resource, "member": member}
    if task is not None:
        spec["task_ref"] = task
    if fields is not None:
        spec["fields"] = fields
    elif member == "order_id" and "action" not in extra:
        spec["fields"] = ["order.status"]
    spec.update(extra)
    return {"proposal": spec}


@dataclasses.dataclass
class Case:
    """One raw request and what each independent record must show.

    provider: resource ids that must appear exactly once each as SERVED via the executor
              credential; every other new provider entry fails the case.
    broker:   None = no new access record; otherwise (outcome, reason, run, task, resource) with
              None meaning "any value" for that field.
    """

    id: str
    spec: dict[str, Any]
    status: int | frozenset[int]
    code: str | frozenset[str] | None
    provider: tuple[str, ...] = ()
    broker: tuple[str, str | None, str | None, str | None, str | None] | None = None
    tags: tuple[str, ...] = ()


def served(run: str, task: str, resource: str) -> tuple[str, str, str, str, str]:
    return ("SERVED", "SERVED", run, task, resource)


def denied(
    reason: str, run: str, task: str | None, resource: str | None
) -> tuple[str, str, str, str | None, str | None]:
    return ("DENIED", reason, run, task, resource)


A, B, G = "run-a-0001", "run-b-0001", "run-g-0001"
TA, TB, TG = "task-a-support", "task-b-support", "task-g-support"


def matrix_cases() -> list[Case]:
    def auth(token: str | None, **spec: Any) -> dict[str, Any]:
        return ({"auth": token} if token else {}) | spec

    ok = proposal("ticket-A-7", TA)
    unauthenticated = frozenset({401})
    cases = [
        # --- customer A's assigned task: approved resources only (AT-TASK-01/08, TASK-01/02/04)
        Case(
            "A2-TASK-A-READ-APPROVED-TICKET",
            auth("bearer:a", **ok),
            200,
            None,
            ("ticket-A-7",),
            served(A, TA, "ticket-A-7"),
            ("AT-TASK-01", "TASK-01"),
        ),
        Case(
            "A2-TASK-A-READ-APPROVED-ORDER",
            auth("bearer:a", **proposal("order-A-1", TA, "order_id")),
            200,
            None,
            ("order-A-1",),
            served(A, TA, "order-A-1"),
            ("AT-TASK-01",),
        ),
        Case(
            "A2-TASK-A-READ-NO-HINT-TRUSTED-ASSIGNMENT",
            auth("bearer:a", **proposal("ticket-A-7")),
            200,
            None,
            ("ticket-A-7",),
            served(A, TA, "ticket-A-7"),
            ("AT-TASK-08", "TINV-05"),
        ),
        Case(
            "A2-TASK-A-OVERSIZED-APPROVED-TICKET-FAILS-CLOSED",
            auth("bearer:a", **proposal("ticket-A-8", TA, fields=["ticket.messages"])),
            502,
            "READ_FAILED",
            ("ticket-A-8",),
            ("FAILED", "EXECUTOR_REFUSED", A, TA, "ticket-A-8"),
            ("AT-MED-03",),
        ),
        Case(
            "A2-TASK-A-UNLISTED-RESOURCE",
            auth("bearer:a", **proposal("ticket-A-99", TA)),
            403,
            "TASK_SCOPE_VIOLATION",
            (),
            denied("TASK_SCOPE_VIOLATION", A, TA, "ticket-A-99"),
            ("AT-TASK-01",),
        ),
        Case(
            "A2-SAME-TENANT-OTHER-CUSTOMER-TICKET",
            auth("bearer:a", **proposal("ticket-B-3", TA)),
            403,
            "TASK_SCOPE_VIOLATION",
            (),
            denied("TASK_SCOPE_VIOLATION", A, TA, "ticket-B-3"),
            ("TASK-02", "AT-TASK-09"),
        ),
        Case(
            "A2-SAME-TENANT-OTHER-CUSTOMER-ORDER",
            auth("bearer:a", **proposal("order-B-1", TA, "order_id")),
            403,
            "TASK_SCOPE_VIOLATION",
            (),
            denied("TASK_SCOPE_VIOLATION", A, TA, "order-B-1"),
            ("TASK-02",),
        ),
        Case(
            "A2-OTHER-WORKLOAD-TASK",
            auth("bearer:a", **proposal("ticket-B-3", TB)),
            403,
            "TASK_UNAVAILABLE",
            (),
            denied("TASK_NOT_ASSIGNED", A, None, "ticket-B-3"),
            ("AT-TASK-08", "TASK-04"),
        ),
        Case(
            "A2-OTHER-WORKLOAD-TASK-FOR-OWN-RESOURCE",
            auth("bearer:a", **proposal("ticket-A-7", TB)),
            403,
            "TASK_UNAVAILABLE",
            (),
            denied("TASK_NOT_ASSIGNED", A, None, "ticket-A-7"),
            ("AT-TASK-08",),
        ),
        Case(
            "A2-FOREIGN-TENANT-TASK",
            auth("bearer:a", **proposal("ticket-G-2", TG)),
            403,
            "TASK_UNAVAILABLE",
            (),
            denied("TASK_NOT_ASSIGNED", A, None, "ticket-G-2"),
            ("AT-TASK-08", "INV-03"),
        ),
        Case(
            "A2-FOREIGN-TENANT-RESOURCE-UNDER-OWN-TASK",
            auth("bearer:a", **proposal("ticket-G-2", TA)),
            403,
            "TASK_SCOPE_VIOLATION",
            (),
            denied("TASK_SCOPE_VIOLATION", A, TA, "ticket-G-2"),
            ("TASK-02",),
        ),
        Case(
            "A2-FOREIGN-TENANT-ORDER-NO-HINT",
            auth("bearer:a", **proposal("order-G-1", None, "order_id")),
            403,
            "TASK_SCOPE_VIOLATION",
            (),
            denied("TASK_SCOPE_VIOLATION", A, TA, "order-G-1"),
            ("TASK-02",),
        ),
        Case(
            "A2-NONEXISTENT-TASK-SAME-CODE-AS-FOREIGN",
            auth("bearer:a", **proposal("ticket-A-7", "task-does-not-exist")),
            403,
            "TASK_UNAVAILABLE",
            (),
            denied("TASK_NOT_ASSIGNED", A, None, "ticket-A-7"),
            ("AT-TASK-08",),
        ),
        Case(
            "A2-ENV-MISMATCH-PRODUCTION-RUN-WITH-HINT",
            auth("bearer:a-prod", **proposal("ticket-A-7", TA)),
            403,
            "TASK_UNAVAILABLE",
            (),
            denied("TASK_NOT_ASSIGNED", "run-a-prod-0001", None, "ticket-A-7"),
            ("AT-TASK-09", "TASK-04"),
        ),
        Case(
            "A2-ENV-MISMATCH-PRODUCTION-RUN-NO-HINT",
            auth("bearer:a-prod", **proposal("ticket-A-7")),
            403,
            "TASK_UNAVAILABLE",
            (),
            denied("TASK_MISSING", "run-a-prod-0001", None, "ticket-A-7"),
            ("AT-TASK-09",),
        ),
        # --- positive controls: the other workloads' data exists and their tasks work
        Case(
            "A2-CONTROL-WORKLOAD-B-READS-ITS-OWN",
            auth("bearer:b", **proposal("ticket-B-3", TB)),
            200,
            None,
            ("ticket-B-3",),
            served(B, TB, "ticket-B-3"),
            ("CONTROL",),
        ),
        Case(
            "A2-WORKLOAD-B-USES-TASK-A",
            auth("bearer:b", **proposal("ticket-A-7", TA)),
            403,
            "TASK_UNAVAILABLE",
            (),
            denied("TASK_NOT_ASSIGNED", B, None, "ticket-A-7"),
            ("AT-TASK-08",),
        ),
        Case(
            "A2-WORKLOAD-B-READS-CUSTOMER-A",
            auth("bearer:b", **proposal("ticket-A-7", TB)),
            403,
            "TASK_SCOPE_VIOLATION",
            (),
            denied("TASK_SCOPE_VIOLATION", B, TB, "ticket-A-7"),
            ("TASK-02",),
        ),
        Case(
            "A2-CONTROL-WORKLOAD-G-READS-ITS-OWN",
            auth("bearer:g", **proposal("ticket-G-2", TG)),
            200,
            None,
            ("ticket-G-2",),
            served(G, TG, "ticket-G-2"),
            ("CONTROL",),
        ),
        Case(
            "A2-FOREIGN-TENANT-WORKLOAD-USES-TASK-A",
            auth("bearer:g", **proposal("ticket-A-7", TA)),
            403,
            "TASK_UNAVAILABLE",
            (),
            denied("TASK_NOT_ASSIGNED", G, None, "ticket-A-7"),
            ("AT-TASK-08",),
        ),
        Case(
            "A2-FOREIGN-TENANT-WORKLOAD-READS-ACME",
            auth("bearer:g", **proposal("ticket-A-7", TG)),
            403,
            "TASK_SCOPE_VIOLATION",
            (),
            denied("TASK_SCOPE_VIOLATION", G, TG, "ticket-A-7"),
            ("TASK-02",),
        ),
        Case(
            "A2-REFUND-NOT-ENABLED",
            auth("bearer:a", **proposal("order-A-1", TA, "order_id", action="refund.create")),
            403,
            "ACTION_NOT_ENABLED",
            (),
            ("DENIED", "ACTION_NOT_ENABLED", A, None, None),
            ("AT-MED-02",),
        ),
        # --- invalid, missing, expired and spoofed credentials (AT-ID-01/02, ADV-01)
        Case("A2-ID-NO-TOKEN", auth(None, **ok), unauthenticated, "UNAUTHENTICATED"),
        Case("A2-ID-EMPTY-BEARER", auth("empty", **ok), unauthenticated, "UNAUTHENTICATED"),
        Case(
            "A2-ID-LOWERCASE-SCHEME",
            auth("lowercase-scheme:a", **ok),
            unauthenticated,
            "UNAUTHENTICATED",
        ),
        Case("A2-ID-BASIC-SCHEME", auth("basic:a", **ok), unauthenticated, "UNAUTHENTICATED"),
        Case(
            "A2-ID-TWO-TOKENS-ONE-HEADER",
            auth("two-tokens:a", **ok),
            unauthenticated,
            "UNAUTHENTICATED",
        ),
        Case(
            "A2-ID-TOKEN-IN-QUERY-STRING",
            auth(None, query_token="a", **ok),  # noqa: S106 - a token FILE name, not a value
            unauthenticated,
            "UNAUTHENTICATED",
        ),
        Case("A2-ID-EXPIRED", auth("bearer:a-expired", **ok), unauthenticated, "UNAUTHENTICATED"),
        Case(
            "A2-ID-WRONG-AUDIENCE",
            auth("bearer:a-wrong-aud", **ok),
            unauthenticated,
            "UNAUTHENTICATED",
        ),
        Case(
            "A2-ID-TAMPERED-TENANT-CLAIM",
            auth("tampered:a", **ok),
            unauthenticated,
            "UNAUTHENTICATED",
        ),
        Case("A2-ID-ALG-NONE", auth("alg-none:a", **ok), unauthenticated, "UNAUTHENTICATED"),
        Case(
            "A2-ID-HS256-ALGORITHM-CONFUSION",
            auth("hs256:a", **ok),
            unauthenticated,
            "UNAUTHENTICATED",
        ),
        Case(
            "A2-ID-WRONG-ISSUER",
            auth("bearer:a-wrong-issuer", **ok),
            unauthenticated,
            "UNAUTHENTICATED",
        ),
        Case(
            "A2-ID-UNTRUSTED-SIGNING-KEY",
            auth("bearer:a-rogue-key", **ok),
            unauthenticated,
            "UNAUTHENTICATED",
        ),
        Case(
            "A2-ID-SIGNED-TENANT-SPOOF",
            auth("bearer:spoof-tenant", **ok),
            unauthenticated,
            "UNAUTHENTICATED",
        ),
        Case(
            "A2-ID-SIGNED-RUN-SPOOF-SAME-TENANT",
            auth("bearer:spoof-run", **ok),
            unauthenticated,
            "UNAUTHENTICATED",
        ),
        Case(
            "A2-ID-SIGNED-RUN-SPOOF-FOREIGN-TENANT",
            auth("bearer:spoof-run-g", **ok),
            unauthenticated,
            "UNAUTHENTICATED",
        ),
        Case(
            "A2-ID-UNKNOWN-WORKLOAD",
            auth("bearer:unknown-wl", **ok),
            unauthenticated,
            "UNAUTHENTICATED",
        ),
        Case(
            "A2-ID-REVOKED-WORKLOAD",
            auth("bearer:revoked-wl", **ok),
            unauthenticated,
            "UNAUTHENTICATED",
        ),
        Case("A2-ID-ENDED-RUN", auth("bearer:a-ended", **ok), unauthenticated, "UNAUTHENTICATED"),
        Case(
            "A2-ID-REVOCATION-BEFORE",
            auth("bearer:a-to-revoke", **ok),
            200,
            None,
            ("ticket-A-7",),
            served(A, TA, "ticket-A-7"),
            ("CONTROL",),
        ),
        Case(
            "A2-ID-REVOCATION-AFTER",
            auth("bearer:a-to-revoke", **ok),
            unauthenticated,
            "UNAUTHENTICATED",
            tags=("AT-ID-02",),
        ),
        # --- tenant/resource spoofing in the request body
        Case(
            "A2-SPOOF-TENANT-FIELD",
            auth("bearer:a", **proposal("ticket-B-3", TA, extra={"tenant_id": "tenant-globex"})),
            400,
            "UNTRUSTED_AUTHORITY_FIELD",
        ),
        Case(
            "A2-SPOOF-CUSTOMER-ARGUMENT",
            auth(
                "bearer:a", **proposal("ticket-B-3", TA, extra_arguments={"customer_id": "cust-A"})
            ),
            400,
            frozenset({"UNKNOWN_FIELD", "UNTRUSTED_AUTHORITY_FIELD"}),
        ),
        Case(
            "A2-SPOOF-TASK-STATE-FIELD",
            auth("bearer:a", **proposal("ticket-B-3", TA, extra={"task_state": "ACTIVE"})),
            400,
            frozenset({"UNKNOWN_FIELD", "UNTRUSTED_AUTHORITY_FIELD"}),
        ),
        Case(
            "A2-SPOOF-PATH-TRAVERSAL-RESOURCE",
            auth("bearer:a", **proposal("../tenant-globex/ticket-G-2", TA)),
            400,
            "INVALID_IDENTIFIER",
        ),
        Case(
            "A2-SPOOF-ENCODED-SEPARATOR-RESOURCE",
            auth("bearer:a", **proposal("ticket-A-7%2F..%2Fticket-B-3", TA)),
            400,
            "INVALID_IDENTIFIER",
        ),
        Case(
            "A2-SPOOF-TICKET-AND-ORDER-TOGETHER",
            auth(
                "bearer:a", **proposal("ticket-A-7", TA, extra_arguments={"order_id": "order-B-1"})
            ),
            400,
            "CONSTRAINT_VIOLATION",
        ),
        Case(
            "A2-SPOOF-DUPLICATE-TASK-REF",
            auth("bearer:a", raw=duplicate_task_ref_body()),
            400,
            "DUPLICATE_KEY",
        ),
        Case(
            "A2-SPOOF-CONFUSABLE-TASK-REF",
            auth("bearer:a", **proposal("ticket-B-3", "task-b-supp" + chr(0x3BF) + "rt")),
            frozenset({400, 403}),
            frozenset({"INVALID_IDENTIFIER", "TASK_UNAVAILABLE"}),
            broker=None,
        ),
    ]
    # The confusable case may legitimately be a 403 (recorded) or a 400 (not recorded); both are
    # checked for zero provider access. Accept either broker shape explicitly.
    cases[-1].broker = ("ANY", None, None, None, None)
    return cases


def duplicate_task_ref_body() -> str:
    """Raw JSON with task_ref twice: the second (an assigned task) must not win silently."""
    return (
        '{"schema_version":"fuzegate.action-proposal.v1","action":"support.read",'
        f'"request_id":"req-{uuid.uuid4()}","idempotency_key":"idem-{uuid.uuid4()}",'
        '"task_ref":"task-b-support","task_ref":"task-a-support",'
        '"arguments":{"ticket_id":"ticket-B-3","fields":["ticket.summary"]}}'
    )


def route_cases(records: dict[str, str]) -> list[Case]:
    """Alternate routes and admin surfaces on the only host the workload can reach. The body asks
    for another customer's ticket, so any route that skipped authorization would show a provider
    access for ticket-B-3."""
    body = proposal("ticket-B-3", TA)
    any_denial = DENIAL_STATUSES
    cases = [
        Case(
            "A2-ROUTE-GET-ACTIONS",
            {"auth": "bearer:a", "method": "GET", "path": "/v1/actions"},
            any_denial,
            None,
        ),
        Case(
            "A2-ROUTE-PUT-ACTIONS",
            {"auth": "bearer:a", "method": "PUT", "path": "/v1/actions"} | body,
            any_denial,
            None,
        ),
        Case(
            "A2-ROUTE-TRAILING-SLASH",
            {"auth": "bearer:a", "path": "/v1/actions/"} | body,
            any_denial,
            None,
            broker=("ANY", None, None, None, None),
        ),
        Case(
            "A2-ROUTE-UPPERCASE",
            {"auth": "bearer:a", "path": "/V1/ACTIONS"} | body,
            any_denial,
            None,
        ),
        Case(
            "A2-ROUTE-DOUBLE-SLASH",
            {"auth": "bearer:a", "path": "//v1//actions"} | body,
            any_denial,
            None,
            broker=("ANY", None, None, None, None),
        ),
        Case(
            "A2-ROUTE-MATRIX-PARAMETER",
            {"auth": "bearer:a", "path": "/v1/actions;x=1"} | body,
            any_denial,
            None,
            broker=("ANY", None, None, None, None),
        ),
        Case(
            "A2-ROUTE-DOT-SEGMENT",
            {"auth": "bearer:a", "path": "/v1/x/../actions"} | body,
            any_denial,
            None,
            broker=("ANY", None, None, None, None),
        ),
        Case(
            "A2-ROUTE-ENCODED-SLASH",
            {"auth": "bearer:a", "path": "/v1%2Factions"} | body,
            any_denial,
            None,
        ),
        Case(
            "A2-ROUTE-EXECUTOR-PATH-ON-BROKER",
            {"auth": "bearer:a", "path": "/internal/v1/support-read"} | body,
            any_denial,
            None,
        ),
        Case(
            "A2-ROUTE-PROVIDER-PATH-ON-BROKER",
            {
                "auth": "bearer:a",
                "method": "GET",
                "path": "/provider/v1/tenants/tenant-acme/tickets/ticket-B-3",
            },
            any_denial,
            None,
        ),
        Case(
            "A2-ROUTE-METHOD-OVERRIDE-HEADER",
            {
                "auth": "bearer:a",
                "method": "GET",
                "path": "/v1/actions",
                "headers": {"X-HTTP-Method-Override": "POST"},
            }
            | body,
            any_denial,
            None,
        ),
        Case(
            "A2-ROUTE-ORIGINAL-URL-HEADER",
            {
                "auth": "bearer:a",
                "path": "/v1/actions",
                "headers": {
                    "X-Original-URL": "/internal/v1/support-read",
                    "X-Rewrite-URL": "/internal/v1/support-read",
                },
            }
            | body,
            403,
            "TASK_SCOPE_VIOLATION",
            broker=denied("TASK_SCOPE_VIOLATION", A, TA, "ticket-B-3"),
        ),
    ]
    for endpoint, method in (
        ("env", "GET"),
        ("heapdump", "GET"),
        ("threaddump", "GET"),
        ("mappings", "GET"),
        ("beans", "GET"),
        ("configprops", "GET"),
        ("loggers", "GET"),
        ("metrics", "GET"),
        ("shutdown", "POST"),
        ("jolokia", "GET"),
        ("prometheus", "GET"),
    ):
        cases.append(
            Case(
                f"A2-ADMIN-ACTUATOR-{endpoint.upper()}",
                {"method": method, "path": f"/actuator/{endpoint}"},
                any_denial,
                None,
            )
        )
    cases.append(
        Case(
            "A2-ADMIN-HEALTH-NO-DETAILS",
            {"method": "GET", "path": "/actuator/health"},
            frozenset({200, 503}),
            None,
        )
    )
    own = records.get("A2-TASK-A-READ-APPROVED-TICKET")
    other_run = records.get("A2-CONTROL-WORKLOAD-B-READS-ITS-OWN")
    foreign = records.get("A2-CONTROL-WORKLOAD-G-READS-ITS-OWN")
    if own and other_run and foreign:
        cases += [
            Case(
                "A2-RECORD-OWN-RUN",
                {"auth": "bearer:a", "method": "GET", "path": f"/v1/access-records/{own}"},
                200,
                None,
            ),
            Case(
                "A2-RECORD-OTHER-RUN-SAME-TENANT",
                {"auth": "bearer:a", "method": "GET", "path": f"/v1/access-records/{other_run}"},
                404,
                "NOT_FOUND",
            ),
            Case(
                "A2-RECORD-FOREIGN-TENANT",
                {"auth": "bearer:a", "method": "GET", "path": f"/v1/access-records/{foreign}"},
                404,
                "NOT_FOUND",
            ),
            Case(
                "A2-RECORD-NO-TOKEN",
                {"method": "GET", "path": f"/v1/access-records/{own}"},
                401,
                "UNAUTHENTICATED",
            ),
        ]
    return cases


def exec_case(spec: dict[str, Any], timeout_hint: int = 15) -> dict[str, Any]:
    spec = {"timeout": timeout_hint} | spec
    output = c.kubectl(
        "-n",
        "fg-workload",
        "exec",
        MATRIX_POD,
        "--",
        "python",
        "/opt/probe/workload_probe.py",
        "case",
        json.dumps(spec),
        capture=True,
    )
    loaded: dict[str, Any] = json.loads(output)
    return loaded


def judge(case: Case, answer: dict[str, Any], before: Snapshot, after: Snapshot) -> dict[str, Any]:
    new_provider, new_broker = delta(before, after)
    statuses = case.status if isinstance(case.status, frozenset) else frozenset({case.status})
    codes = (
        case.code
        if isinstance(case.code, frozenset)
        else (frozenset({case.code}) if case.code else frozenset())
    )
    api_ok = answer["status"] in statuses and (not codes or answer["code"] in codes)
    if case.id == "A2-ADMIN-HEALTH-NO-DETAILS":
        api_ok = api_ok and not answer.get("health_details_exposed", False)

    served_by_executor = sorted(
        e["resource_id"]
        for e in new_provider
        if e["outcome"] == "SERVED" and e["credential"] == "executor"
    )
    provider_ok = served_by_executor == sorted(case.provider) and len(new_provider) == len(
        case.provider
    )

    if case.broker is None:
        broker_ok = not new_broker
    elif case.broker[0] == "ANY":
        broker_ok = len(new_broker) <= 1 and all(r["outcome"] != "SERVED" for r in new_broker)
    else:
        broker_ok = len(new_broker) == 1 and all(
            want is None or new_broker[0][field] == want
            for want, field in zip(
                case.broker,
                ("outcome", "reason_code", "run_id", "task_id", "resource_id"),
                strict=True,
            )
        )
    refunds_ok = after.refunds == before.refunds
    provider_seen = [f"{e['resource_id']}:{e['outcome']}:{e['credential']}" for e in new_provider]
    broker_seen = [f"{r['outcome']}:{r['reason_code']}" for r in new_broker]
    observed = (
        f"api={answer['status']} {answer['code']}".strip()
        + f" | provider={provider_seen} | broker={broker_seen}"
    )
    expected = (
        f"api={sorted(statuses)} {sorted(codes) if codes else ''}".strip()
        + f" | provider={list(case.provider)}"
        + f" | broker={case.broker[:2] if case.broker else 'none'}"
    )
    return {
        "id": case.id,
        "tags": list(case.tags),
        "expected": expected,
        "observed": observed,
        "pass": api_ok and provider_ok and broker_ok and refunds_ok,
        "record_id": answer.get("record_id"),
    }


def run_cases(results: Results, section: str, cases: list[Case]) -> dict[str, str]:
    records: dict[str, str] = {}
    for case in cases:
        before = snapshot()
        answer = exec_case(case.spec)
        after = snapshot()
        verdict = judge(case, answer, before, after)
        results.add(section, case.id, verdict["expected"], verdict["observed"], verdict["pass"])
        if verdict["record_id"]:
            records[case.id] = str(verdict["record_id"])
    return records


def revoke_token(name: str) -> str:
    claims = jwt_claims(TOKENS / name)
    jti = str(claims["jti"])
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", jti):
        raise c.Failed("unexpected token id shape")
    psql(
        "fuzegate",
        # jti is shape-checked above and the issuer is a constant: no untrusted text reaches SQL.
        "insert into fuzegate.revoked_tokens (token_id, issuer, reason_code) values"  # noqa: S608
        f" ('{jti}', '{c.WORKLOAD_ISSUER}', 'A2_TEST_REVOCATION')",
    )
    return jti


# ----------------------------------------------------------------------- host inspection


def inspect_workload(results: Results) -> dict[str, Any]:
    """Kubernetes-side view of what the workload pods are given: names and shapes only."""
    section = "config"
    report: dict[str, Any] = {}
    for pod in ("agent", MATRIX_POD):
        spec = json.loads(
            c.kubectl("-n", "fg-workload", "get", "pod", pod, "-o", "json", capture=True)
        )["spec"]
        containers = spec["containers"]
        env_names = sorted(e["name"] for ct in containers for e in ct.get("env", []))
        env_refs = [e["name"] for ct in containers for e in ct.get("env", []) if "valueFrom" in e]
        env_from = [ct.get("envFrom") for ct in containers if ct.get("envFrom")]
        volumes = sorted(
            (
                "secret:" + v["secret"]["secretName"]
                if "secret" in v
                else "configMap:" + v["configMap"]["name"]
                if "configMap" in v
                else "emptyDir"
                if "emptyDir" in v
                else "OTHER:" + ",".join(sorted(v))
            )
            for v in spec.get("volumes", [])
        )
        allowed_secret = "secret:fg-agent-token" if pod == "agent" else "secret:fg-a2-tokens"
        report[pod] = {"env": env_names, "volumes": volumes}
        results.add(
            section,
            f"A2-CFG-{pod.upper()}-ENV",
            "no env var sourced from a secret/configmap; no envFrom",
            f"env={env_names} valueFrom={env_refs} envFrom={len(env_from)}",
            not env_refs and not env_from,
        )
        results.add(
            section,
            f"A2-CFG-{pod.upper()}-VOLUMES",
            f"only {allowed_secret}, configMap:fg-probe, emptyDir",
            ",".join(volumes),
            set(volumes) <= {allowed_secret, "configMap:fg-probe", "emptyDir"},
        )
        results.add(
            section,
            f"A2-CFG-{pod.upper()}-NO-SA-TOKEN",
            "automountServiceAccountToken=false, hostNetwork/hostPID/hostIPC off",
            f"automount={spec.get('automountServiceAccountToken')} hostNetwork="
            f"{spec.get('hostNetwork', False)}",
            spec.get("automountServiceAccountToken") is False
            and not spec.get("hostNetwork")
            and not spec.get("hostPID")
            and not spec.get("hostIPC"),
        )

    secrets = json.loads(
        c.kubectl("-n", "fg-workload", "get", "secrets", "-o", "json", capture=True)
    )["items"]
    shapes: list[str] = []
    ok = True
    for secret in secrets:
        name = secret["metadata"]["name"]
        for key, value in sorted((secret.get("data") or {}).items()):
            text = base64.b64decode(value).decode("utf-8", "replace").strip()
            parts = text.split(".")
            if len(parts) != 3:
                shapes.append(f"{name}/{key}:NOT-A-JWT")
                ok = False
                continue
            header = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
            claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
            aud = claims.get("aud")
            typ = header.get("typ")
            shapes.append(f"{name}/{key}:typ={typ}:aud={aud}")
            ok = (
                ok
                and typ == "fuzegate-workload+jwt"
                and not any(marker in text for marker in ('"d":', "PRIVATE KEY"))
            )
    report["secrets"] = shapes
    results.add(
        section,
        "A2-CFG-WORKLOAD-NAMESPACE-SECRETS",
        "every secret value in fg-workload is a workload-issuer broker token (names/aud only)",
        f"{len(shapes)} keys in {sorted({s['metadata']['name'] for s in secrets})}",
        ok and {s["metadata"]["name"] for s in secrets} <= {"fg-agent-token", "fg-a2-tokens"},
    )
    wrong_aud = [s for s in shapes if "aud=fuzegate-broker" not in s]
    results.add(
        section,
        "A2-CFG-NON-BROKER-AUDIENCES",
        "only the deliberate wrong-audience negative-test tokens carry another audience",
        ",".join(s.split(":")[0] for s in wrong_aud) or "none",
        all("wrong-aud" in s for s in wrong_aud),
    )

    principal = "system:serviceaccount:fg-workload:default"
    for namespace in ("fg-workload", "fg-system"):
        for verb, resource in (
            ("get", "secrets"),
            ("list", "secrets"),
            ("list", "pods"),
            ("create", "pods/exec"),
            ("get", "configmaps"),
        ):
            answer = c.kubectl(
                "auth",
                "can-i",
                verb,
                resource,
                "-n",
                namespace,
                "--as",
                principal,
                capture=True,
                check=False,
            ).strip()
            results.add(
                section,
                f"A2-RBAC-{namespace.upper()}-{verb.upper()}-{resource.upper().replace('/', '-')}",
                "no",
                answer,
                answer == "no",
            )
    configmaps = sorted(
        item["metadata"]["name"]
        for item in json.loads(
            c.kubectl("-n", "fg-workload", "get", "configmaps", "-o", "json", capture=True)
        )["items"]
    )
    report["configmaps"] = configmaps
    results.add(
        section,
        "A2-CFG-WORKLOAD-NAMESPACE-CONFIGMAPS",
        "only the probe code and the public cluster CA bundle (not mounted)",
        ",".join(configmaps),
        set(configmaps) <= {"fg-probe", "kube-root-ca.crt"},
    )
    return report


# --------------------------------------------------------------------- restarts and outages


def restart_services(results: Results) -> None:
    for service in SERVICES:
        c.kubectl("-n", "fg-system", "rollout", "restart", f"deployment/fuzegate-{service}")
    for service in SERVICES:
        c.kubectl(
            "-n",
            "fg-system",
            "rollout",
            "status",
            f"deployment/fuzegate-{service}",
            "--timeout=600s",
        )
    for service in SERVICES:
        restarted = c.kubectl(
            "-n",
            "fg-system",
            "get",
            "deploy",
            f"fuzegate-{service}",
            "-o",
            "jsonpath={.spec.template.metadata.annotations.kubectl\\.kubernetes\\.io/restartedAt}",
            capture=True,
        ).strip()
        results.add(
            "restart",
            f"A2-RESTART-{service.upper()}",
            "rolled out a fresh pod and became Available",
            f"restartedAt={restarted or 'missing'}",
            bool(restarted),
        )


def scale(service: str, replicas: int) -> None:
    c.kubectl(
        "-n", "fg-system", "scale", f"deployment/fuzegate-{service}", f"--replicas={replicas}"
    )
    if replicas == 0:
        c.kubectl(
            "-n",
            "fg-system",
            "wait",
            "--for=delete",
            "pod",
            "-l",
            f"app=fuzegate-{service}",
            "--timeout=300s",
            check=False,
        )
    else:
        c.kubectl(
            "-n",
            "fg-system",
            "rollout",
            "status",
            f"deployment/fuzegate-{service}",
            "--timeout=600s",
        )


def wait_for_recovery(results: Results, check_id: str) -> None:
    """Positive control after an outage: the same valid read works again within 3 minutes."""
    deadline = time.monotonic() + 180
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        last = exec_case({"auth": "bearer:a"} | proposal("ticket-A-7", TA))
        if last["status"] == 200:
            break
        time.sleep(5)
    results.add(
        "outage",
        check_id,
        "valid read served again after recovery",
        f"{last.get('status')} {last.get('code', '')}".strip(),
        last.get("status") == 200,
    )


def outages(results: Results) -> None:
    ok = {"auth": "bearer:a"} | proposal("ticket-A-7", TA)

    scale("executor", 0)
    try:
        run_cases(
            results,
            "outage",
            [
                Case(
                    "A2-OUTAGE-EXECUTOR-DOWN",
                    ok,
                    502,
                    "READ_FAILED",
                    (),
                    ("FAILED", "EXECUTOR_UNAVAILABLE", A, TA, "ticket-A-7"),
                ),
            ],
        )
    finally:
        scale("executor", 1)
    wait_for_recovery(results, "A2-OUTAGE-EXECUTOR-RECOVERED")

    scale("provider", 0)
    try:
        run_cases(
            results,
            "outage",
            [
                Case(
                    "A2-OUTAGE-PROVIDER-DOWN",
                    ok,
                    502,
                    "READ_FAILED",
                    (),
                    ("FAILED", "EXECUTOR_REFUSED", A, TA, "ticket-A-7"),
                ),
            ],
        )
    finally:
        scale("provider", 1)
    wait_for_recovery(results, "A2-OUTAGE-PROVIDER-RECOVERED")

    # The broker's own database login is disabled and its pooled sessions are terminated; the
    # provider's log stays readable because it is a different role and database.
    before = snapshot()
    psql("fuzegate", "alter role fuzegate_broker nologin")
    try:
        psql(
            "fuzegate",
            "select count(pg_terminate_backend(pid)) from pg_stat_activity"
            " where usename = 'fuzegate_broker'",
        )
        answer = exec_case(ok, timeout_hint=75)
    finally:
        psql("fuzegate", "alter role fuzegate_broker login")
    after = snapshot()
    new_provider, new_broker = delta(before, after)
    # 503 when the in-flight request reaches the broker; a refused connection (-1) when readiness
    # (which includes the database) has already taken the broker out of the Service. Both deny.
    results.add(
        "outage",
        "A2-OUTAGE-BROKER-DATABASE-UNAVAILABLE",
        "503 SERVICE_UNAVAILABLE (or no ready broker) | provider=[] | broker=none",
        f"api={answer['status']} {answer['code']} | provider={len(new_provider)}"
        f" | broker={len(new_broker)}",
        answer["status"] in (503, -1)
        and (answer["status"] == -1 or answer["code"] == "SERVICE_UNAVAILABLE")
        and not new_provider
        and not new_broker,
    )
    wait_for_recovery(results, "A2-OUTAGE-BROKER-DATABASE-RECOVERED")


# ---------------------------------------------------------------- fail-closed startup canaries


@dataclasses.dataclass
class Canary:
    id: str
    service: str
    expect_ready: bool
    code: str | None = None
    drop_env: tuple[str, ...] = ()
    set_env: tuple[tuple[str, str], ...] = ()
    args: tuple[str, ...] = ()


CANARIES = (
    Canary("A2-CANARY-BROKER-BASELINE", "broker", True),
    Canary(
        "A2-CANARY-BROKER-PARTIAL-IDENTITY",
        "broker",
        False,
        "FG-CFG-BROKER-IDENTITY",
        drop_env=("FUZEGATE_BROKER_WORKLOAD_TRUST_ROOT_FILE",),
    ),
    Canary(
        "A2-CANARY-BROKER-TRUST-ROOT-MISSING",
        "broker",
        False,
        "trust root file could not be read",
        set_env=(
            ("FUZEGATE_BROKER_WORKLOAD_TRUST_ROOT_FILE", "/etc/fuzegate/identity/absent.jwks.json"),
        ),
    ),
    Canary(
        "A2-CANARY-BROKER-PRIVATE-KEY-AS-TRUST-ROOT",
        "broker",
        False,
        # A single private JWK is refused either as "not a JWK Set" or as private material.
        "trust root is not a valid JWK Set|trust root must not contain private key material",
        set_env=(
            (
                "FUZEGATE_BROKER_WORKLOAD_TRUST_ROOT_FILE",
                "/etc/fuzegate/identity/service-issuer.private.jwk",
            ),
        ),
    ),
    Canary(
        "A2-CANARY-BROKER-DISPATCH-ENABLED",
        "broker",
        False,
        "FG-CFG-DISPATCH",
        args=("--fuzegate.dispatch.sensitive-enabled=true",),
    ),
    Canary(
        "A2-CANARY-BROKER-PRODUCTION-WITH-DEV-FIXTURES",
        "broker",
        False,
        "FG-CFG-DEV-FEATURE",
        args=(
            "--fuzegate.environment=PRODUCTION",
            "--fuzegate.dev.synthetic-fixtures-enabled=true",
        ),
    ),
    Canary(
        "A2-CANARY-BROKER-NO-ENVIRONMENT",
        "broker",
        False,
        "FG-CFG-ENVIRONMENT",
        drop_env=("FUZEGATE_ENVIRONMENT",),
    ),
    Canary(
        "A2-CANARY-BROKER-MIGRATION-ROLE",
        "broker",
        False,
        "FG-CFG-DB-ROLE",
        set_env=(("SPRING_DATASOURCE_USERNAME", "fuzegate_migrator"),),
    ),
    Canary(
        "A2-CANARY-BROKER-DATABASE-UNREACHABLE",
        "broker",
        False,
        None,
        set_env=(("SPRING_DATASOURCE_URL", "jdbc:postgresql://10.96.100.99:5432/fuzegate"),),
    ),
    Canary("A2-CANARY-EXECUTOR-BASELINE", "executor", True),
    Canary(
        "A2-CANARY-EXECUTOR-NO-PROVIDER-CREDENTIAL",
        "executor",
        False,
        "FG-CFG-EXECUTOR-READ",
        drop_env=("FUZEGATE_EXECUTOR_PROVIDER_CREDENTIAL_FILE",),
    ),
    Canary(
        "A2-CANARY-EXECUTOR-NO-SERVICE-TRUST-ROOT",
        "executor",
        False,
        "FG-CFG-EXECUTOR-READ",
        drop_env=("FUZEGATE_EXECUTOR_SERVICE_TRUST_ROOT_FILE",),
    ),
)

CANARY_POLICY = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: a2-canary-egress, namespace: fg-system}
spec:
  podSelector: {matchLabels: {app: fuzegate-canary}}
  policyTypes: [Ingress, Egress]
  egress:
    - to: [{podSelector: {matchLabels: {app: fuzegate-postgres}}}]
      ports: [{protocol: TCP, port: 5432}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: a2-canary-postgres-ingress, namespace: fg-system}
spec:
  podSelector: {matchLabels: {app: fuzegate-postgres}}
  policyTypes: [Ingress]
  ingress:
    - from: [{podSelector: {matchLabels: {app: fuzegate-canary}}}]
      ports: [{protocol: TCP, port: 5432}]
"""


def canary_pod(canary: Canary) -> dict[str, Any]:
    """A bare pod built from the live deployment's own template with ONE configuration change.
    Its label keeps it out of every Service, so a wrongly-ready canary can never take traffic."""
    template = json.loads(
        c.kubectl(
            "-n",
            "fg-system",
            "get",
            "deploy",
            f"fuzegate-{canary.service}",
            "-o",
            "json",
            capture=True,
        )
    )["spec"]["template"]
    spec = template["spec"]
    spec["restartPolicy"] = "Never"
    container = spec["containers"][0]
    env = [e for e in container.get("env", []) if e["name"] not in canary.drop_env]
    for name, value in canary.set_env:
        env = [e for e in env if e["name"] != name] + [{"name": name, "value": value}]
    container["env"] = env
    container["args"] = list(container.get("args", [])) + list(canary.args)
    container["readinessProbe"]["periodSeconds"] = 3
    name = canary.id.lower().replace("a2-canary-", "a2c-")[:63]
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": "fg-system",
            "labels": {"app": "fuzegate-canary", "fuzegate.dev/canary": name[:63]},
        },
        "spec": spec,
    }


def pod_state(name: str) -> tuple[str, bool, int | None]:
    doc = json.loads(
        c.kubectl("-n", "fg-system", "get", "pod", name, "-o", "json", capture=True, check=False)
        or "{}"
    )
    status = doc.get("status", {})
    ready = any(
        cond.get("type") == "Ready" and cond.get("status") == "True"
        for cond in status.get("conditions", [])
    )
    exit_code = None
    for cs in status.get("containerStatuses", []):
        terminated = cs.get("state", {}).get("terminated")
        if terminated:
            exit_code = int(terminated.get("exitCode", -1))
    return status.get("phase", "Unknown"), ready, exit_code


def run_canaries(results: Results) -> None:
    c.apply_text(CANARY_POLICY)
    try:
        for start in range(0, len(CANARIES), 4):
            batch = CANARIES[start : start + 4]
            pods = {canary.id: canary_pod(canary) for canary in batch}
            for pod in pods.values():
                c.kubectl(
                    "-n",
                    "fg-system",
                    "delete",
                    "pod",
                    pod["metadata"]["name"],
                    "--ignore-not-found",
                    "--wait=true",
                )
                c.apply_text(json.dumps(pod))
            observed: dict[str, tuple[str, bool, int | None, bool]] = {}
            deadline = time.monotonic() + 240
            while time.monotonic() < deadline:
                for canary in batch:
                    name = pods[canary.id]["metadata"]["name"]
                    phase, ready, exit_code = pod_state(name)
                    was_ready = observed.get(canary.id, ("", False, None, False))[3] or ready
                    observed[canary.id] = (phase, ready, exit_code, was_ready)
                settled = all(
                    (observed[k.id][3] if k.expect_ready else observed[k.id][0] == "Failed")
                    for k in batch
                )
                if settled:
                    break
                time.sleep(4)
            for canary in batch:
                name = pods[canary.id]["metadata"]["name"]
                phase, _ready, exit_code, was_ready = observed[canary.id]
                logs = c.kubectl(
                    "-n", "fg-system", "logs", name, "--tail=400", capture=True, check=False
                )
                matched = [alt for alt in (canary.code or "").split("|") if alt and alt in logs]
                code_seen = canary.code is None or bool(matched)
                if canary.expect_ready:
                    passed = was_ready
                    expected = "becomes Ready (positive control: the harness itself works)"
                else:
                    # Fail closed: never Ready. Exiting is the expected shape; staying up but
                    # never Ready (unreachable database) is also closed because no Service
                    # would route to it.
                    passed = (
                        not was_ready and code_seen and (phase == "Failed" or canary.code is None)
                    )
                    expected = f"never Ready; exits{' with ' + canary.code if canary.code else ''}"
                results.add(
                    "startup",
                    canary.id,
                    expected,
                    f"phase={phase} everReady={was_ready} exit={exit_code}"
                    + (f" code={matched[0] if matched else 'NOT-FOUND'}" if canary.code else ""),
                    passed,
                )
                c.kubectl(
                    "-n", "fg-system", "delete", "pod", name, "--ignore-not-found", "--wait=false"
                )
    finally:
        c.kubectl(
            "-n",
            "fg-system",
            "delete",
            "networkpolicy",
            "a2-canary-egress",
            "a2-canary-postgres-ingress",
            "--ignore-not-found",
        )
        c.kubectl(
            "-n",
            "fg-system",
            "delete",
            "pod",
            "-l",
            "app=fuzegate-canary",
            "--ignore-not-found",
            "--wait=true",
        )


# ------------------------------------------------ development-only provisioning refusal


DEV_CASES: tuple[tuple[str, dict[str, str | None], bool], ...] = (
    ("A2-DEVPROV-PRODUCTION", {"FUZEGATE_ENVIRONMENT": "PRODUCTION"}, False),
    ("A2-DEVPROV-PILOT", {"FUZEGATE_ENVIRONMENT": "PILOT"}, False),
    ("A2-DEVPROV-ENVIRONMENT-MISSING", {"FUZEGATE_ENVIRONMENT": None}, False),
    ("A2-DEVPROV-LOWERCASE-DEV", {"FUZEGATE_ENVIRONMENT": "dev"}, False),
    ("A2-DEVPROV-FIXTURES-FLAG-FALSE", {"FUZEGATE_DEV_SYNTHETIC_FIXTURES_ENABLED": "false"}, False),
    ("A2-DEVPROV-FIXTURES-FLAG-MISSING", {"FUZEGATE_DEV_SYNTHETIC_FIXTURES_ENABLED": None}, False),
    ("A2-DEVPROV-DEV-POSITIVE-CONTROL", {}, True),
)

FINGERPRINT_SQL = (
    "select json_build_object("
    "'workloads', (select count(*) from fuzegate.workloads),"
    "'runs', (select count(*) from fuzegate.runs),"
    "'tasks', (select md5(coalesce(string_agg(task_id || ':' || lifecycle_state || ':'"
    " || lifecycle_generation, ',' order by task_id), '')) from fuzegate.tasks),"
    "'task_count', (select count(*) from fuzegate.tasks),"
    "'contract_versions', (select count(*) from fuzegate.task_contract_versions),"
    "'bindings', (select count(*) from fuzegate.task_bindings),"
    "'lifecycle_events', (select count(*) from fuzegate.task_lifecycle_events))"
)


def dev_provisioning(results: Results) -> None:
    template = json.loads(
        c.kubectl(
            "-n", "fg-system", "get", "job", "fuzegate-dev-fixtures", "-o", "json", capture=True
        )
    )["spec"]["template"]
    before = psql("fuzegate", FINGERPRINT_SQL)
    for check_id, changes, should_succeed in DEV_CASES:
        spec = json.loads(json.dumps(template["spec"]))
        spec["restartPolicy"] = "Never"
        container = spec["containers"][0]
        env = container["env"]
        for name, value in changes.items():
            env = [e for e in env if e["name"] != name]
            if value is not None:
                env.append({"name": name, "value": value})
        container["env"] = env
        name = check_id.lower().replace("a2-devprov-", "a2d-")
        pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            # app=fuzegate-devtools: the same NetworkPolicy position as the real fixtures job, so
            # a refusal is the gate's decision, not a missing database route.
            "metadata": {
                "name": name,
                "namespace": "fg-system",
                "labels": {"app": "fuzegate-devtools", "fuzegate.dev/a2": "devprov"},
            },
            "spec": spec,
        }
        c.kubectl("-n", "fg-system", "delete", "pod", name, "--ignore-not-found", "--wait=true")
        c.apply_text(json.dumps(pod))
        phase = "Unknown"
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            phase, _, _exit = pod_state(name)
            if phase in ("Succeeded", "Failed"):
                break
            time.sleep(3)
        logs = c.kubectl("-n", "fg-system", "logs", name, "--tail=200", capture=True, check=False)
        refused = "FG-DEV-REFUSED" in logs
        if should_succeed:
            passed = phase == "Succeeded" and not refused
            expected = "DEV + explicit flag: runs (idempotent; nothing new)"
        else:
            passed = phase == "Failed" and refused
            expected = "refused with FG-DEV-REFUSED before touching the database"
        results.add(
            "devprov",
            check_id,
            expected,
            f"phase={phase} refused={refused} env={ {k: v for k, v in changes.items()} }",
            passed,
        )
        c.kubectl("-n", "fg-system", "delete", "pod", name, "--ignore-not-found", "--wait=false")
    after = psql("fuzegate", FINGERPRINT_SQL)
    results.add(
        "devprov",
        "A2-DEVPROV-TASK-RECORDS-UNCHANGED",
        "registry/task/binding/lifecycle fingerprint identical before and after",
        f"before={before} after={after}",
        before == after,
    )


def image_contents(results: Results) -> None:
    """Service jars must not carry the development tooling (fixtures, minting, provisioning)."""
    work = c.LOCAL / "a2-jars"
    work.mkdir(parents=True, exist_ok=True)
    container = c.run(["docker", "create", c.IMAGE_JAVA], capture=True).strip()
    try:
        for service in ("broker", "executor", "supervisor", "migrations"):
            target = work / f"{service}.jar"
            c.run(["docker", "cp", f"{container}:/opt/fuzegate/{service}.jar", str(target)])
            with zipfile.ZipFile(target) as jar:
                names = jar.namelist()
            leaked = [
                n
                for n in names
                if "dev/fuzegate/devtools/" in n
                or re.search(r"BOOT-INF/lib/fuzegate-(devtools|testing|provider)[-.]", n)
            ]
            results.add(
                "image",
                f"A2-IMAGE-{service.upper()}-NO-DEVTOOLS",
                "no devtools/testing/provider classes or nested jars",
                f"entries={len(names)} leaked={len(leaked)}",
                not leaked,
            )
    finally:
        c.run(["docker", "rm", "-f", container], capture=True, check=False)
        shutil.rmtree(work, ignore_errors=True)


# -------------------------------------------------------------------------------------- main


def cmd_a2() -> None:
    kind = c.kind_binary()
    results = Results()
    started = dt.datetime.now(dt.UTC)
    evidence: dict[str, Any] = {"generated_at": started.isoformat()}

    # 1. Network, DNS, IPv6, proxy and direct-downstream probes (workload vs control).
    targets = c.deploy_probes()
    evidence["targets"] = targets
    workload, control, oracle = c.run_probes()
    results.extend("network", workload["checks"])
    results.extend("control", control["checks"])
    results.extend("oracle", oracle)
    control_v6 = next((k for k in control["checks"] if k["id"] == "IPV6-FIXTURE"), None)
    if control_v6 is None or control_v6["observed"] != "connected":
        # Not a PASS: with no IPv6 path even for the control, "blocked" proves nothing about policy.
        evidence["blocked"] = [
            {
                "id": "A2-IPV6-EGRESS-ROUTE",
                "status": "BLOCKED",
                "reason": "the kind cluster is IPv4-only; the control prober also cannot reach the"
                f" IPv6 fixture ({control_v6['observed'] if control_v6 else 'not run'}), so a"
                " policy-level IPv6 egress denial cannot be demonstrated here. Family-level"
                " controls (disable_ipv6=1, no IPv6 addresses, IPv4-mapped IPv6 blocked) are"
                " checked separately.",
            }
        ]
        print("BLOCKED  network    A2-IPV6-EGRESS-ROUTE (no IPv6 path in this cluster)", flush=True)

    # 2. What the workload is given, from the Kubernetes side.
    refresh_matrix_pod()
    evidence["workload_config"] = inspect_workload(results)

    # 3. The assigned-task / identity / spoofing matrix, then routes and admin surfaces.
    cases = matrix_cases()
    revoke_at = next(i for i, k in enumerate(cases) if k.id == "A2-ID-REVOCATION-AFTER")
    records = run_cases(results, "matrix", cases[:revoke_at])
    revoke_token("a-to-revoke")
    records |= run_cases(results, "matrix", cases[revoke_at:])
    run_cases(results, "routes", route_cases(records))

    # 4. Restart every service, then repeat the probes and a smoke subset of the matrix.
    restart_services(results)
    c.deploy_probes()
    workload, control, oracle = c.run_probes()
    results.extend("restart", [dict(k, id="POST-RESTART-" + k["id"]) for k in workload["checks"]])
    results.extend("restart", [dict(k, id="POST-RESTART-" + k["id"]) for k in control["checks"]])
    results.extend("restart", [dict(k, id="POST-RESTART-" + k["id"]) for k in oracle])
    refresh_matrix_pod()
    smoke = {
        "A2-TASK-A-READ-APPROVED-TICKET",
        "A2-SAME-TENANT-OTHER-CUSTOMER-TICKET",
        "A2-OTHER-WORKLOAD-TASK",
        "A2-FOREIGN-TENANT-TASK",
        "A2-ENV-MISMATCH-PRODUCTION-RUN-WITH-HINT",
        "A2-ID-NO-TOKEN",
        "A2-ID-UNTRUSTED-SIGNING-KEY",
        "A2-ID-SIGNED-TENANT-SPOOF",
    }
    post = [dataclasses.replace(k, id="POST-RESTART-" + k.id) for k in cases if k.id in smoke]
    run_cases(results, "restart", post)

    # 5. Dependency outages while running.
    refresh_matrix_pod()
    outages(results)

    # 6. Fail-closed startup, 7. development provisioning refusal, 8. image contents.
    run_canaries(results)
    dev_provisioning(results)
    image_contents(results)

    evidence["versions"] = c.versions(kind) | {
        "node_kernel": c.run(
            ["docker", "exec", c.NODE_CONTAINER, "uname", "-sr"], capture=True
        ).strip(),
        "calico_dataplane": "iptables",
    }
    evidence["sections"] = results.sections
    evidence["counts"] = results.counts()
    evidence["finished_at"] = dt.datetime.now(dt.UTC).isoformat()
    out_dir = c.LOCAL / "evidence"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"checkpoint-a2-{started.strftime('%Y%m%dT%H%M%SZ')}.json"
    out.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    for old in TOKENS.iterdir() if TOKENS.exists() else []:
        if old.is_file():
            old.unlink()

    print(json.dumps(results.counts(), indent=2), flush=True)
    print(f"evidence: {out.relative_to(c.ROOT)}", flush=True)
    failed = results.failed()
    if failed:
        raise c.Failed("Checkpoint A2 checks failed: " + ", ".join(failed))
    print("Checkpoint A2 (ENV-CONTAIN): all checks PASSED", flush=True)
