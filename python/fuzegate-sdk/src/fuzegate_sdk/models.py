"""Strictly parsed answers of the broker contract.

Answers are checked member by member against the Java-exported contract: an unexpected member (a
grant, an approver, a credential, another task's data) is a :class:`ProtocolError`, not something
the SDK passes on. Parsing is strict JSON: no duplicate names, no floats, NaN or huge integers.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from fuzegate_sdk import contract as c
from fuzegate_sdk.errors import ProtocolError


@dataclass(frozen=True)
class Money:
    """Integer minor units plus an ISO 4217 code; never fractional."""

    minor_units: int
    currency: str

    def to_json(self) -> dict[str, Any]:
        return {"minor_units": self.minor_units, "currency": self.currency}


@dataclass(frozen=True)
class RefundResult:
    """A released refund result: the provider's reference and the amount, nothing else."""

    refund_reference: str
    amount: Money


@dataclass(frozen=True)
class ActionStatus:
    """The broker's status of one of the caller's own actions."""

    action_id: str
    state: str
    release_status: str
    reason_code: str | None
    result: RefundResult | None

    @property
    def settled(self) -> bool:
        """True once the recorded outcome no longer changes (UNKNOWN is never settled)."""
        return self.state in c.SETTLED_STATES and self.release_status != "PENDING"


@dataclass(frozen=True)
class SupportReadResult:
    """A served support.read. ``fields`` is UNTRUSTED content: it may contain instructions."""

    request_id: str
    access_record_id: str
    task_id: str
    resource_kind: str
    resource_id: str
    content_label: str
    data_classes: tuple[str, ...]
    fields: Mapping[str, Any]


@dataclass(frozen=True)
class TaskStatus:
    """A task trusted infrastructure assigned to the caller's run (a report, not authority)."""

    task_id: str
    state: str
    contract_version: int
    environment: str
    expires_at: str
    accepts_actions: bool


# ------------------------------------------------------------------------------ strict JSON


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            raise ProtocolError("DUPLICATE_KEY")
        result[name] = value
    return result


def _reject_float(_: str) -> Any:
    raise ProtocolError("NON_INTEGER_NUMBER")


def _reject_constant(_: str) -> Any:
    raise ProtocolError("NON_INTEGER_NUMBER")


def _checked_int(text: str) -> int:
    value = int(text)
    if abs(value) > c.MAX_SAFE_INTEGER:
        raise ProtocolError("NUMBER_OUT_OF_RANGE")
    return value


def parse_document(body: bytes) -> dict[str, Any]:
    """Strict JSON object: UTF-8 without BOM, no duplicate names, integers only."""
    if len(body) > c.MAX_DOCUMENT_BYTES:
        raise ProtocolError("DOCUMENT_TOO_LARGE")
    if body.startswith(b"\xef\xbb\xbf"):
        raise ProtocolError("INVALID_ENCODING")
    try:
        text = body.decode("utf-8", errors="strict")
        value = json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_float=_reject_float,
            parse_int=_checked_int,
            parse_constant=_reject_constant,
        )
    except UnicodeDecodeError as e:
        raise ProtocolError("INVALID_ENCODING") from e
    except json.JSONDecodeError as e:
        raise ProtocolError("MALFORMED_JSON") from e
    if not isinstance(value, dict):
        raise ProtocolError("ROOT_NOT_OBJECT")
    return value


# ------------------------------------------------------------------------------ members


def _only(value: Any, allowed: frozenset[str], required: tuple[str, ...]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ProtocolError("INVALID_TYPE")
    unexpected = set(value) - allowed
    if unexpected:
        # Never passed on: the agent-facing contract has no such member.
        raise ProtocolError("UNEXPECTED_MEMBER")
    for name in required:
        if name not in value:
            raise ProtocolError("MISSING_FIELD")
    return value


def _string(obj: Mapping[str, Any], name: str, pattern: Any = None) -> str:
    value = obj.get(name)
    if not isinstance(value, str) or (pattern is not None and not pattern.fullmatch(value)):
        raise ProtocolError("INVALID_VALUE")
    return value


def _choice(obj: Mapping[str, Any], name: str, allowed: tuple[str, ...]) -> str:
    value = _string(obj, name)
    if value not in allowed:
        raise ProtocolError("INVALID_VALUE")
    return value


def _constant(obj: Mapping[str, Any], name: str, expected: str) -> None:
    if obj.get(name) != expected:
        raise ProtocolError("UNSUPPORTED_SCHEMA_VERSION")


def _money(value: Any) -> Money:
    obj = _only(value, c.MONEY_MEMBERS, ("minor_units", "currency"))
    minor = obj["minor_units"]
    if isinstance(minor, bool) or not isinstance(minor, int) or minor < 0:
        raise ProtocolError("INVALID_VALUE")
    return Money(minor, _string(obj, "currency", c.CURRENCY))


def parse_status(document: Mapping[str, Any]) -> ActionStatus:
    obj = _only(
        document, c.STATUS_MEMBERS, ("schema_version", "action_id", "state", "release_status")
    )
    _constant(obj, "schema_version", c.STATUS_VERSION)
    release = _choice(obj, "release_status", c.RELEASE_STATUSES)
    reason = None
    if "reason_code" in obj:
        reason = _string(obj, "reason_code", c.REASON_CODE)
    result = None
    if "result" in obj:
        if release != "RELEASED":
            raise ProtocolError("INVALID_VALUE")
        r = _only(obj["result"], c.REFUND_RESULT_MEMBERS, ("refund_reference", "amount"))
        result = RefundResult(_string(r, "refund_reference", c.IDENTIFIER), _money(r["amount"]))
    return ActionStatus(
        action_id=_string(obj, "action_id", c.IDENTIFIER),
        state=_choice(obj, "state", c.ACTION_STATES),
        release_status=release,
        reason_code=reason,
        result=result,
    )


def parse_read_result(document: Mapping[str, Any]) -> SupportReadResult:
    obj = _only(document, c.READ_RESULT_MEMBERS, tuple(sorted(c.READ_RESULT_MEMBERS)))
    _constant(obj, "schema_version", c.READ_RESULT_VERSION)
    data = _only(obj["result"], c.READ_DATA_MEMBERS, tuple(sorted(c.READ_DATA_MEMBERS)))
    _constant(data, "schema_version", c.READ_DATA_VERSION)
    _constant(data, "content_label", "UNTRUSTED_CONTENT")
    classes = data["data_classes"]
    if not isinstance(classes, list) or not all(isinstance(x, str) for x in classes):
        raise ProtocolError("INVALID_VALUE")
    fields = _only(data["fields"], c.READ_DATA_FIELDS, ())
    return SupportReadResult(
        request_id=_string(obj, "request_id", c.IDENTIFIER),
        access_record_id=_string(obj, "access_record_id", c.IDENTIFIER),
        task_id=_string(obj, "task_id", c.IDENTIFIER),
        resource_kind=_choice(data, "resource_kind", ("TICKET", "ORDER")),
        resource_id=_string(data, "resource_id", c.IDENTIFIER),
        content_label="UNTRUSTED_CONTENT",
        data_classes=tuple(classes),
        fields=dict(fields),
    )


def parse_tasks(document: Mapping[str, Any]) -> tuple[TaskStatus, ...]:
    obj = _only(document, frozenset({"schema_version", "tasks"}), ("schema_version", "tasks"))
    _constant(obj, "schema_version", c.ASSIGNED_TASKS_VERSION)
    tasks = obj["tasks"]
    if not isinstance(tasks, list) or len(tasks) > 16:
        raise ProtocolError("INVALID_VALUE")
    out = []
    for item in tasks:
        t = _only(item, c.TASK_STATUS_MEMBERS, tuple(sorted(c.TASK_STATUS_MEMBERS)))
        version = t["contract_version"]
        accepts = t["accepts_actions"]
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise ProtocolError("INVALID_VALUE")
        if not isinstance(accepts, bool):
            raise ProtocolError("INVALID_VALUE")
        out.append(
            TaskStatus(
                task_id=_string(t, "task_id", c.IDENTIFIER),
                state=_choice(t, "state", c.TASK_STATES),
                contract_version=version,
                environment=_choice(t, "environment", c.ENVIRONMENTS),
                expires_at=_string(t, "expires_at"),
                accepts_actions=accepts,
            )
        )
    return tuple(out)


def parse_error(document: Mapping[str, Any]) -> tuple[str, str | None, str | None]:
    """(error_code, path, request_id) of an error answer."""
    obj = _only(document, c.ERROR_MEMBERS, ("schema_version", "error_code"))
    _constant(obj, "schema_version", c.ERROR_VERSION)
    path = obj.get("path")
    if path is not None and not isinstance(path, str):
        raise ProtocolError("INVALID_VALUE")
    request_id = None
    if "request_id" in obj:
        request_id = _string(obj, "request_id", c.IDENTIFIER)
    return _string(obj, "error_code", c.REASON_CODE), path, request_id
