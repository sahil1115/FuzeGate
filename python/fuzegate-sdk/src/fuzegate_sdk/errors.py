"""Typed errors of the FuzeGate agent SDK.

Every error carries only a stable code, the HTTP status, the caller's own request id and, where one
exists, the action id. None carries a credential, a token, request content or a server body.

The category follows the HTTP status and the code refines it (the Java catalogue
``AgentErrorCode``, exported as ``x-fuzegate-agent-error-codes``). An answer the SDK cannot place is
never treated as success.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    from fuzegate_sdk.models import ActionStatus


class FuzeGateError(Exception):
    """Base class. ``str(error)`` shows the category, code and status only."""

    category: ClassVar[str] = "ERROR"

    def __init__(
        self,
        code: str,
        *,
        status: int | None = None,
        request_id: str | None = None,
        action_id: str | None = None,
        path: str | None = None,
    ) -> None:
        self.code = code
        self.status = status
        self.request_id = request_id
        self.action_id = action_id
        self.path = path
        super().__init__(self._describe())

    def _describe(self) -> str:
        parts = [f"{self.category}: {self.code}"]
        if self.status is not None:
            parts.append(f"HTTP {self.status}")
        if self.path:
            parts.append(f"at {self.path}")
        if self.action_id:
            parts.append(f"action {self.action_id}")
        if self.request_id:
            parts.append(f"request {self.request_id}")
        return ", ".join(parts)


class InvalidRequest(FuzeGateError):
    """The proposal broke the contract (400). Nothing was recorded; fix the request."""

    category = "INVALID_REQUEST"


class Unauthenticated(FuzeGateError):
    """No valid workload identity (401): expired, revoked, contained or not for the broker."""

    category = "UNAUTHENTICATED"


class CredentialRejected(FuzeGateError):
    """Refused locally, before any network access: not a short-lived broker workload token.

    The SDK sends only a ``fuzegate-workload+jwt`` for audience ``fuzegate-broker`` that lives at
    most 15 minutes. A human, operator, service or downstream credential is never sent. The broker
    verifies the token again; this check only keeps other credentials off the wire.
    """

    category = "CREDENTIAL_REJECTED"


class TaskError(FuzeGateError):
    """The trusted task does not permit this now (403, TASK_*).

    Only a trusted human or workflow can activate, resume, amend or renew a task; the SDK cannot,
    and it never creates a replacement task or a new action to get around this error.
    """

    category = "TASK"


class TaskUnavailable(TaskError):
    """No trusted assignment matches (the hint named no task of this run, or several match)."""


class TaskNotActive(TaskError):
    """The task is DRAFT, PAUSED, COMPLETED, EXPIRED or REVOKED, or outside its validity."""


class TaskEnvironmentMismatch(TaskError):
    """The run's environment is not the task's."""


class TaskStateChanged(TaskError):
    """The task's version or lifecycle generation changed after the action was bound."""


class TaskScopeViolation(TaskError):
    """The operation or target is outside the task's deterministic scope."""


class TaskLimitExceeded(TaskError):
    """A cumulative task ceiling would be exceeded."""


class ActionDenied(FuzeGateError):
    """Denied by policy, authority, budget, release rules or approval (403)."""

    category = "DENIED"


class ActionNotEnabled(ActionDenied):
    """The operation is not enabled in this deployment (public sensitive dispatch is disabled)."""


class NotFound(FuzeGateError):
    """Unknown, or not visible to this workload (404)."""

    category = "NOT_FOUND"


class IdempotencyConflict(FuzeGateError):
    """The idempotency key was already used with a different request (409)."""

    category = "CONFLICT"


class RateLimited(FuzeGateError):
    """Rate limited before the body was read (429); nothing was recorded."""

    category = "RATE_LIMITED"


class Unavailable(FuzeGateError):
    """A dependency is unavailable and FuzeGate failed closed (502/503).

    For a state-changing proposal the action may have been recorded: resend the same request (same
    idempotency key), which returns the recorded action instead of creating another.
    """

    category = "UNAVAILABLE"


class ProtocolError(FuzeGateError):
    """The answer did not match the contract (unexpected member, redirect, size, status)."""

    category = "PROTOCOL"


class OutcomeUncertain(FuzeGateError):
    """The request may have reached the broker, but no answer arrived.

    This is **not** evidence that nothing happened. Resend the *same* request object: its
    idempotency key makes the broker return the recorded action rather than create a new one.
    """

    category = "OUTCOME_UNCERTAIN"


class DuplicateOfUnresolvedAction(FuzeGateError):
    """Refused locally: a new request repeats a state-changing action whose outcome is unresolved.

    An UNKNOWN or uncertain effect may already have happened. FuzeGate reconciles it; proposing a
    replacement under a new idempotency key could duplicate the effect.
    """

    category = "UNRESOLVED_DUPLICATE"


class ResultNotAvailable(FuzeGateError):
    """The action has no released result now. ``status`` is the status just read."""

    category = "NO_RESULT"

    def __init__(self, code: str, status_view: ActionStatus) -> None:
        self.status_view = status_view
        super().__init__(code, status=200, action_id=status_view.action_id)


class ResultPending(ResultNotAvailable):
    """Not settled yet (approval, execution or release pending)."""


class ResultWithheld(ResultNotAvailable):
    """The response is withheld by the current release rules."""


class NoResult(ResultNotAvailable):
    """The action settled and has nothing to release (a delivered customer.reply, for example).

    Nothing more will arrive: the status itself is the answer.
    """


class OutcomeUnknown(ResultNotAvailable):
    """The effect may or may not have happened; FuzeGate is reconciling it. Do not re-propose."""


class ActionNotSucceeded(ResultNotAvailable):
    """Denied, cancelled or failed without effect."""


class WaitTimeout(ResultNotAvailable):
    """Polling ended before the action settled. For UNKNOWN, the effect may have happened."""


_TASK_ERRORS: dict[str, type[TaskError]] = {
    "TASK_UNAVAILABLE": TaskUnavailable,
    "TASK_NOT_ACTIVE": TaskNotActive,
    "TASK_ENVIRONMENT_MISMATCH": TaskEnvironmentMismatch,
    "TASK_STATE_CHANGED": TaskStateChanged,
    "TASK_SCOPE_VIOLATION": TaskScopeViolation,
    "TASK_LIMIT_EXCEEDED": TaskLimitExceeded,
}


def error_for(
    status: int,
    code: str,
    *,
    request_id: str | None = None,
    path: str | None = None,
) -> FuzeGateError:
    """The typed error for an error answer (status first, then the code within its category)."""
    kind: type[FuzeGateError]
    if status == 400:
        kind = InvalidRequest
    elif status == 401:
        kind = Unauthenticated
    elif status == 403:
        if code in _TASK_ERRORS:
            kind = _TASK_ERRORS[code]
        elif code == "ACTION_NOT_ENABLED":
            kind = ActionNotEnabled
        else:
            kind = ActionDenied
    elif status == 404:
        kind = NotFound
    elif status == 409:
        kind = IdempotencyConflict
    elif status == 429:
        kind = RateLimited
    elif status in (502, 503):
        kind = Unavailable
    else:
        kind = ProtocolError
    return kind(code, status=status, request_id=request_id, path=path)
