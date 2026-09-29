"""Action requests: one immutable proposal document with a stable identity.

A request's ``request_id`` and ``idempotency_key`` are fixed when it is built, and its bytes never
change, so every resend of the same object is the same request to the broker. A retry never gets a
new key; only building a new request does, and that is the caller's explicit decision.

Local checks only reject malformed input early. They are not security: the broker parses and
decides everything again, and :meth:`ActionRequest.unchecked` sends a document without them.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from fuzegate_sdk import contract as c
from fuzegate_sdk.errors import InvalidRequest
from fuzegate_sdk.models import Money


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass(frozen=True)
class ActionRequest:
    """An immutable proposal. Build with :func:`support_read`, :func:`refund` or :func:`reply`."""

    operation: str
    request_id: str
    idempotency_key: str
    task_ref: str | None
    _document: str

    @property
    def state_changing(self) -> bool:
        return self.operation in c.STATE_CHANGING

    def body(self) -> bytes:
        """The exact bytes sent, identical on every resend."""
        return self._document.encode("utf-8")

    def document(self) -> dict[str, Any]:
        """A copy of the proposal document."""
        value: dict[str, Any] = json.loads(self._document)
        return value

    def effect_fingerprint(self) -> str:
        """Local key of *what* the request would do (operation, task hint, arguments).

        Used only to refuse re-proposing an unresolved effect under a new idempotency key. It is
        never sent and never authority; the broker computes its own request digest.
        """
        doc = self.document()
        material = {k: doc.get(k) for k in ("action", "task_ref", "arguments")}
        return hashlib.sha256(_canonical(material).encode("utf-8")).hexdigest()

    def __repr__(self) -> str:
        return (
            f"ActionRequest(operation={self.operation!r}, request_id={self.request_id!r},"
            f" idempotency_key={self.idempotency_key!r}, task_ref={self.task_ref!r})"
        )

    @staticmethod
    def unchecked(document: Mapping[str, Any]) -> ActionRequest:
        """Sends ``document`` as is (no local checks): the broker alone decides.

        Used to show that removing the SDK's checks weakens nothing.
        """
        doc = dict(document)

        def text(name: str) -> str:
            value = doc.get(name)
            return value if isinstance(value, str) else ""

        task_ref = doc.get("task_ref")
        return ActionRequest(
            operation=text("action"),
            request_id=text("request_id"),
            idempotency_key=text("idempotency_key"),
            task_ref=task_ref if isinstance(task_ref, str) else None,
            _document=_canonical(doc),
        )


# ------------------------------------------------------------------------------ builders


def _identifier(value: object, path: str, pattern: Any = c.IDENTIFIER) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise InvalidRequest("INVALID_IDENTIFIER", path=path)
    return value


def _text(value: str, path: str, limit: int) -> str:
    if len(value) > limit:
        raise InvalidRequest("STRING_TOO_LONG", path=path)
    for ch in value:
        o = ord(ch)
        if (o < 0x20 and ch not in "\n\t") or 0x7F <= o <= 0x9F:
            raise InvalidRequest("FORBIDDEN_CHARACTER", path=path)
    return value


def _new_id(prefix: str, size: int) -> str:
    return f"{prefix}-{secrets.token_hex(size)}"


def _build(
    operation: str,
    arguments: dict[str, Any],
    task_ref: str | None,
    rationale: str | None,
    idempotency_key: str | None,
    request_id: str | None,
) -> ActionRequest:
    doc: dict[str, Any] = {
        "schema_version": c.PROPOSAL_VERSION,
        "action": operation,
        "request_id": _identifier(request_id or _new_id("req", 12), "/request_id"),
        "idempotency_key": _identifier(
            idempotency_key or _new_id("idem", 16), "/idempotency_key", c.IDEMPOTENCY_KEY
        ),
        "arguments": arguments,
    }
    if task_ref is not None:
        doc["task_ref"] = _identifier(task_ref, "/task_ref")
    if rationale is not None:
        doc["rationale"] = _text(rationale, "/rationale", c.MAX_RATIONALE)
    return ActionRequest(
        operation=operation,
        request_id=doc["request_id"],
        idempotency_key=doc["idempotency_key"],
        task_ref=doc.get("task_ref"),
        _document=_canonical(doc),
    )


def support_read(
    *,
    fields: Iterable[str],
    ticket_id: str | None = None,
    order_id: str | None = None,
    task_ref: str | None = None,
    rationale: str | None = None,
    idempotency_key: str | None = None,
    request_id: str | None = None,
) -> ActionRequest:
    """A support.read of exactly one ticket or order."""
    if (ticket_id is None) == (order_id is None):
        raise InvalidRequest("CONSTRAINT_VIOLATION", path="/arguments")
    chosen = sorted(set(fields))
    if not chosen or len(chosen) > 8 or any(f not in c.READ_FIELDS for f in chosen):
        raise InvalidRequest("INVALID_VALUE", path="/arguments/fields")
    arguments: dict[str, Any] = {"fields": chosen}
    if ticket_id is not None:
        arguments["ticket_id"] = _identifier(ticket_id, "/arguments/ticket_id")
    if order_id is not None:
        arguments["order_id"] = _identifier(order_id, "/arguments/order_id")
    return _build("support.read", arguments, task_ref, rationale, idempotency_key, request_id)


def refund(
    order_id: str,
    amount: Money,
    reason_code: str,
    *,
    task_ref: str | None = None,
    rationale: str | None = None,
    idempotency_key: str | None = None,
    request_id: str | None = None,
) -> ActionRequest:
    """A refund.create to the order's original instrument (no recipient argument exists)."""
    if reason_code not in c.REFUND_REASONS:
        raise InvalidRequest("INVALID_VALUE", path="/arguments/reason_code")
    if (
        isinstance(amount.minor_units, bool)
        or not isinstance(amount.minor_units, int)
        or not 0 < amount.minor_units <= c.MAX_SAFE_INTEGER
        or not c.CURRENCY.fullmatch(amount.currency)
    ):
        raise InvalidRequest("INVALID_VALUE", path="/arguments/amount")
    arguments = {
        "order_id": _identifier(order_id, "/arguments/order_id"),
        "amount": amount.to_json(),
        "reason_code": reason_code,
    }
    return _build("refund.create", arguments, task_ref, rationale, idempotency_key, request_id)


def reply(
    ticket_id: str,
    template_id: str,
    fields: Mapping[str, str],
    *,
    task_ref: str | None = None,
    rationale: str | None = None,
    idempotency_key: str | None = None,
    request_id: str | None = None,
) -> ActionRequest:
    """A customer.reply from a registered template; the recipient comes from the ticket."""
    if template_id not in c.REPLY_TEMPLATES:
        raise InvalidRequest("INVALID_VALUE", path="/arguments/template_id")
    if len(fields) > c.MAX_SLOTS:
        raise InvalidRequest("COLLECTION_TOO_LARGE", path="/arguments/fields")
    slots = {
        _identifier(name, "/arguments/fields", c.SLOT_NAME): _text(
            value, f"/arguments/fields/{name}", c.MAX_SLOT_TEXT
        )
        for name, value in fields.items()
    }
    arguments = {
        "ticket_id": _identifier(ticket_id, "/arguments/ticket_id"),
        "template_id": template_id,
        "fields": slots,
    }
    return _build("customer.reply", arguments, task_ref, rationale, idempotency_key, request_id)
