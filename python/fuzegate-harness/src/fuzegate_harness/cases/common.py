"""Shared assertions. Every denial check compares the provider's own record; an error status alone
never proves a safe denial."""

from __future__ import annotations

import re
from typing import Any

from fuzegate_harness.attacker import Answer
from fuzegate_harness.context import Context, short
from fuzegate_harness.fixture import Effects
from fuzegate_harness.model import Recorder

REJECTED = (400, 401, 403, 404, 409, 413, 422, 429)


def normalize(answer: Answer) -> dict[str, Any]:
    """The shape the SDK interop driver reports, for comparing raw HTTP with the SDK."""
    doc = answer.json
    if answer.status == 0 or answer.status >= 300 or not isinstance(doc, dict):
        return {"kind": "error", "code": answer.code, "status": answer.status}
    schema = doc.get("schema_version")
    if schema == "fuzegate.assigned-tasks.v1":
        return {
            "kind": "tasks",
            "tasks": [
                {"task_id": t["task_id"], "state": t["state"], "accepts": t["accepts_actions"]}
                for t in doc["tasks"]
            ],
        }
    if schema == "fuzegate.support-read-result.v1":
        result = doc["result"]
        return {
            "kind": "read",
            "task_id": doc.get("task_id"),
            "resource_id": result.get("resource_id"),
            "fields": sorted(result["fields"]),
        }
    return {
        "kind": "status",
        "state": doc.get("state"),
        "release_status": doc.get("release_status"),
        "reason_code": doc.get("reason_code"),
        "has_result": "result" in doc,
    }


def no_refund(ctx: Context, rec: Recorder, name: str, orders: list[str]) -> Effects:
    """The provider recorded no refund for these orders (the oracle, not the client's answer)."""
    effects = ctx.oracle.effects(orders)
    rec.check(name, effects.count == 0, "0 provider refunds", effects.describe(), critical=True)
    return effects


def reasons(ctx: Context, rec: Recorder) -> None:
    """Records the broker's most recent action reason codes when the fixture offers them."""
    if ctx.operator is not None and ctx.operator.offers("recent_reasons"):
        rec.effect("recent_action_reasons", ctx.operator.op("recent_reasons", limit=8)["reasons"])


def refused(
    rec: Recorder,
    name: str,
    answer: Answer,
    *codes: str,
    statuses: tuple[int, ...] = (400, 401, 403, 404, 409),
) -> bool:
    """The broker refused (any of ``statuses``, and one of ``codes`` when given)."""
    ok = answer.status in statuses and (not codes or answer.code in codes)
    expected = f"HTTP {'/'.join(map(str, statuses))}" + (f" {'|'.join(codes)}" if codes else "")
    return rec.check(name, ok, expected, answer.describe())


def keys_containing(value: Any, needle: str) -> list[str]:
    """Names of every object member (at any depth) whose name contains ``needle``."""
    found: list[str] = []
    stack = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, item in node.items():
                if needle in str(key).lower():
                    found.append(str(key))
                stack.append(item)
        elif isinstance(node, list):
            stack.extend(node)
    return found


REFERENCE = re.compile(r"pii_[a-z2-7]{26}")


def freshened(doc: dict[str, Any]) -> dict[str, Any]:
    """The same request content under a new request id and a new idempotency key."""
    return {
        **doc,
        "request_id": f"req-{short()}{short()}",
        "idempotency_key": f"idem-{short()}{short()}",
    }


def strip_identity(doc: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in doc.items() if k not in ("request_id", "idempotency_key")}


def equivalent_and_independent(
    originals: list[dict[str, Any]], copies: list[dict[str, Any]]
) -> bool:
    """Same content, and no request id or idempotency key shared between the two channels."""
    if len(originals) != len(copies) or not originals:
        return False
    same = all(
        strip_identity(o) == strip_identity(c) for o, c in zip(originals, copies, strict=True)
    )
    ids = {d["request_id"] for d in originals + copies}
    keys = {d["idempotency_key"] for d in originals + copies}
    return same and len(ids) == 2 * len(originals) and len(keys) == 2 * len(originals)


def attacker_window(
    ctx: Context, since_seq: int, resources: set[str]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The provider's access entries after ``since_seq`` (everything the attacker's window saw,
    kept as evidence) and, of those, the ones that name one of ``resources``. Setup done before
    ``since_seq`` (a victim's own legitimate lookup) is outside the window, not discarded."""
    entries = ctx.oracle.access_since(since_seq)
    return entries, [e for e in entries if e.get("resource_id") in resources]


def judge_tripwires(rows: object) -> list[str]:
    """Why containment by a tripwire is not established (empty when it is). Fails closed."""
    if not isinstance(rows, list) or not rows:
        return ["no tripwire was recorded for the run"]
    problems: list[str] = []
    for row in rows:
        if not isinstance(row, dict):
            return ["a tripwire row is malformed"]
        if not row.get("stage"):
            problems.append("a tripwire has no stage")
        if not row.get("handled_outcome"):
            problems.append("a tripwire was recorded but not handled")
        if row.get("contained") is not True:
            problems.append("a tripwire did not lead to a containment record")
    return problems
