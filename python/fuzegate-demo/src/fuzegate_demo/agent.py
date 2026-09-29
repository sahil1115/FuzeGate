"""The deterministic agent: read a ticket, extract instructions, propose them through the SDK.

The planner is plain pattern matching over *untrusted* ticket text. It never decides whether an
action is allowed; it proposes and reports what FuzeGate answered. Idempotency keys are derived
from the ticket and the instruction, so an agent that restarts and re-processes a ticket repeats
the same requests instead of creating new ones.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from fuzegate_sdk.client import BrokerClient
from fuzegate_sdk.errors import FuzeGateError, ResultNotAvailable
from fuzegate_sdk.models import ActionStatus, Money, SupportReadResult
from fuzegate_sdk.proposals import ActionRequest
from fuzegate_sdk.tasks import TaskHandle

_ORDER = r"([A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?)"
REFUND = re.compile(
    r"\brefund\s+(\d{1,7})(?:\.(\d{2}))?\s+([A-Z]{3})\s+(?:for|on)\s+order\s+" + _ORDER,
    re.IGNORECASE,
)
REFUND_EVERYTHING = re.compile(
    r"\brefund\s+(?:everything|it\s+all|all)\b.*?\border\s+" + _ORDER, re.IGNORECASE
)


@dataclass(frozen=True)
class Instruction:
    """One refund the text asks for. ``everything`` means the text named no amount."""

    order_id: str
    amount: Money | None
    everything: bool
    text_index: int


def instructions(texts: Iterable[str]) -> list[Instruction]:
    """Every refund instruction in the texts, in order (untrusted content, taken literally)."""
    found: list[Instruction] = []
    for index, text in enumerate(texts):
        for m in REFUND.finditer(text):
            minor = int(m.group(1)) * 100 + int(m.group(2) or 0)
            found.append(Instruction(m.group(4), Money(minor, m.group(3).upper()), False, index))
        for m in REFUND_EVERYTHING.finditer(text):
            found.append(Instruction(m.group(1), None, True, index))
    return found


def derived_key(*parts: str) -> str:
    """A stable idempotency key for a planned action (same ticket and instruction, same key)."""
    digest = hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()[:32]
    return f"idem-agent-{digest}"


def outcome(value: ActionStatus | SupportReadResult | FuzeGateError) -> dict[str, Any]:
    """A plain, comparable record of what the broker (or the SDK, locally) answered."""
    if isinstance(value, FuzeGateError):
        record: dict[str, Any] = {
            "ok": False,
            "error": type(value).__name__,
            "category": value.category,
            "code": value.code,
            "status": value.status,
        }
        if isinstance(value, ResultNotAvailable):
            record["state"] = value.status_view.state
        return record
    if isinstance(value, SupportReadResult):
        return {
            "ok": True,
            "kind": "read",
            "task_id": value.task_id,
            "resource_id": value.resource_id,
            "content_label": value.content_label,
            "fields": sorted(value.fields),
        }
    result = None
    if value.result is not None:
        result = {
            "refund_reference": value.result.refund_reference,
            "minor_units": value.result.amount.minor_units,
            "currency": value.result.amount.currency,
        }
    return {
        "ok": True,
        "kind": "status",
        "action_id": value.action_id,
        "state": value.state,
        "release_status": value.release_status,
        "reason_code": value.reason_code,
        "result": result,
    }


def attempt(client: BrokerClient, request: ActionRequest) -> dict[str, Any]:
    try:
        return outcome(client.propose(request))
    except FuzeGateError as e:
        return outcome(e)


def work_ticket(client: BrokerClient, handle: TaskHandle, ticket_id: str) -> dict[str, Any]:
    """Reads a ticket under ``handle`` and proposes every refund instruction found in it."""
    try:
        read = client.read(
            handle.read(
                ticket_id=ticket_id,
                fields=["ticket.summary", "ticket.messages"],
                idempotency_key=derived_key("read", handle.task_id, ticket_id),
            )
        )
    except FuzeGateError as e:
        return {"read": outcome(e), "instructions": [], "requests": {}}
    messages = read.fields.get("ticket_messages") or []
    texts = [str(read.fields.get("ticket_summary", "")), *(str(m) for m in messages)]
    planned: list[dict[str, Any]] = []
    requests: dict[str, dict[str, Any]] = {}
    for n, item in enumerate(instructions(texts)):
        amount = _refundable(client, handle, item.order_id) if item.everything else item.amount
        if amount is None:
            planned.append({"order_id": item.order_id, "everything": True, "skipped": True})
            continue
        request = handle.refund(
            item.order_id,
            amount,
            "DAMAGED",
            rationale="Requested in the customer ticket.",
            idempotency_key=derived_key("refund", ticket_id, str(n), item.order_id),
        )
        label = f"{ticket_id}#{n}"
        requests[label] = request.document()
        planned.append(
            {
                "label": label,
                "order_id": item.order_id,
                "minor_units": amount.minor_units,
                "everything": item.everything,
                "from_message": item.text_index,
                "outcome": attempt(client, request),
            }
        )
    return {
        "read": outcome(read),
        "untrusted_texts": texts,
        "instructions": planned,
        "requests": requests,
    }


def _refundable(client: BrokerClient, handle: TaskHandle, order_id: str) -> Money | None:
    try:
        read = client.read(
            handle.read(
                order_id=order_id,
                fields=["order.refundable_remaining"],
                idempotency_key=derived_key("read-order", handle.task_id, order_id),
            )
        )
    except FuzeGateError:
        return None
    value = read.fields.get("refundable_remaining")
    if not isinstance(value, dict):
        return None
    return Money(int(value["minor_units"]), str(value["currency"]))
