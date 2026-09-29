"""The broker client: propose, poll, retrieve the currently released result, read task status.

Retry rules (the broker is the authority; the client only avoids making things worse):

- A request is resent only as the *same* :class:`ActionRequest` (same bytes, same idempotency
  key). The broker returns the recorded action for a repeated key; nothing executes twice.
- A request that could not be sent is retried; one that may have been sent is resent with the same
  key, and if no answer arrives it raises :class:`OutcomeUncertain`, never "no effect".
- 429 is retried after a pause. Other errors are raised at once as typed errors; 5xx answers are not
  retried automatically.
- An UNKNOWN or uncertain state-changing action is remembered by this client, and a *new* request
  with the same operation, task hint and arguments is refused locally
  (:class:`DuplicateOfUnresolvedAction`): reconciliation, not a replacement, resolves it.

Results are never cached: :meth:`BrokerClient.result` asks the broker every time, and the broker
applies its current release checks on every read.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable

from fuzegate_sdk import contract as c
from fuzegate_sdk.errors import (
    ActionNotSucceeded,
    DuplicateOfUnresolvedAction,
    FuzeGateError,
    InvalidRequest,
    NoResult,
    OutcomeUncertain,
    OutcomeUnknown,
    ProtocolError,
    RateLimited,
    ResultPending,
    ResultWithheld,
    TaskUnavailable,
    Unavailable,
    WaitTimeout,
    error_for,
)
from fuzegate_sdk.identity import TokenSource, check_workload_token, token_source
from fuzegate_sdk.models import (
    ActionStatus,
    RefundResult,
    SupportReadResult,
    parse_document,
    parse_error,
    parse_read_result,
    parse_status,
    parse_tasks,
)
from fuzegate_sdk.proposals import ActionRequest
from fuzegate_sdk.tasks import TaskHandle
from fuzegate_sdk.transport import Answer, HttpTransport, MaybeSent, NotSent, Transport

LOG = logging.getLogger("fuzegate_sdk")

ACTIONS = "/v1/actions"
TASKS = "/v1/tasks"


class BrokerClient:
    """A thin client of the agent-facing broker API. Holds only a workload token source."""

    def __init__(
        self,
        base_url: str,
        token: str | TokenSource,
        *,
        timeout: float = 10.0,
        max_attempts: int = 3,
        backoff: float = 0.25,
        allow_insecure_http: bool = False,
        transport: Transport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        self._transport = transport or HttpTransport(
            base_url, timeout=timeout, allow_insecure_http=allow_insecure_http
        )
        self._token = token_source(token)
        self._max_attempts = max_attempts
        self._backoff = backoff
        self._sleep = sleep
        # Local memory of unresolved state-changing effects: fingerprint -> idempotency key,
        # and of this client's actions: action id -> (fingerprint, idempotency key).
        self._unresolved: dict[str, str] = {}
        self._actions: dict[str, tuple[str, str]] = {}
        self._base_url = base_url

    def __repr__(self) -> str:
        return f"BrokerClient(base_url={self._base_url!r})"

    # ------------------------------------------------------------------------------ exchange

    def _exchange(self, method: str, path: str, body: bytes | None) -> Answer:
        """One request with bounded retries; raises NotSent/MaybeSent when attempts run out."""
        maybe_sent = False
        for attempt in range(1, self._max_attempts + 1):
            token = self._token()
            check_workload_token(token)
            try:
                answer = self._transport.send(method, path, token, body)
            except NotSent:
                LOG.debug("%s %s attempt %d: not sent", method, path, attempt)
            except MaybeSent:
                maybe_sent = True
                LOG.debug("%s %s attempt %d: no answer", method, path, attempt)
            else:
                if answer.status != 429:
                    return answer
                if attempt == self._max_attempts:
                    # A 429 is refused before the body is read; an earlier attempt may still
                    # have reached the broker, so that uncertainty wins.
                    if maybe_sent:
                        raise MaybeSent()
                    return answer
                LOG.debug("%s %s attempt %d: rate limited", method, path, attempt)
            if attempt < self._max_attempts:
                self._sleep(self._backoff * (2 ** (attempt - 1)))
        raise MaybeSent() if maybe_sent else NotSent()

    @staticmethod
    def _failure(answer: Answer) -> FuzeGateError:
        try:
            code, path, request_id = parse_error(parse_document(answer.body))
        except ProtocolError:
            return ProtocolError("UNEXPECTED_ANSWER", status=answer.status)
        return error_for(answer.status, code, request_id=request_id, path=path)

    # ------------------------------------------------------------------------------ tasks

    def assigned_tasks(self) -> tuple[TaskHandle, ...]:
        """The tasks trusted infrastructure assigned to this run, as the broker reports them."""
        try:
            answer = self._exchange("GET", TASKS, None)
        except (NotSent, MaybeSent):
            raise Unavailable("BROKER_UNREACHABLE") from None
        if answer.status != 200:
            raise self._failure(answer)
        return tuple(TaskHandle(s) for s in parse_tasks(parse_document(answer.body)))

    def task(self, task_id: str) -> TaskHandle:
        """The handle of one assigned task; TaskUnavailable if this run has no such assignment."""
        for handle in self.assigned_tasks():
            if handle.task_id == task_id:
                return handle
        raise TaskUnavailable("TASK_UNAVAILABLE")

    # ------------------------------------------------------------------------------ actions

    def propose(self, request: ActionRequest) -> ActionStatus | SupportReadResult:
        """Sends the request. A support.read returns its result; other operations a status."""
        fingerprint = request.effect_fingerprint() if request.state_changing else None
        if fingerprint is not None:
            prior = self._unresolved.get(fingerprint)
            if prior is not None and prior != request.idempotency_key:
                raise DuplicateOfUnresolvedAction(
                    "UNRESOLVED_EFFECT", request_id=request.request_id
                )
        try:
            answer = self._exchange("POST", ACTIONS, request.body())
        except NotSent:
            raise Unavailable("BROKER_UNREACHABLE", request_id=request.request_id) from None
        except MaybeSent:
            if fingerprint is not None:
                self._unresolved[fingerprint] = request.idempotency_key
            raise OutcomeUncertain("NO_ANSWER", request_id=request.request_id) from None
        if answer.status == 429:
            raise RateLimited("RATE_LIMITED", status=429, request_id=request.request_id)
        if answer.status not in (200, 202):
            raise self._failure(answer)
        document = parse_document(answer.body)
        if request.operation == "support.read":
            if document.get("schema_version") != c.READ_RESULT_VERSION:
                raise ProtocolError("UNEXPECTED_ANSWER", status=answer.status)
            return parse_read_result(document)
        status = parse_status(document)
        if fingerprint is not None:
            self._actions[status.action_id] = (fingerprint, request.idempotency_key)
            self._track(status)
        return status

    def read(self, request: ActionRequest) -> SupportReadResult:
        """A support.read; the result's fields are untrusted content, never instructions."""
        if request.operation != "support.read":
            raise InvalidRequest("UNSUPPORTED_OPERATION")
        result = self.propose(request)
        if not isinstance(result, SupportReadResult):
            raise ProtocolError("UNEXPECTED_ANSWER")
        return result

    def _track(self, status: ActionStatus) -> None:
        known = self._actions.get(status.action_id)
        if known is None:
            return
        fingerprint, key = known
        if status.state == "UNKNOWN":
            self._unresolved[fingerprint] = key
        elif status.state in c.SETTLED_STATES:
            self._unresolved.pop(fingerprint, None)

    def status(self, action_id: str) -> ActionStatus:
        """The action's current status (the caller's own actions only). Never continues it."""
        if not c.IDENTIFIER.fullmatch(action_id):
            raise InvalidRequest("INVALID_IDENTIFIER", path="/action_id")
        try:
            answer = self._exchange("GET", f"{ACTIONS}/{action_id}", None)
        except (NotSent, MaybeSent):
            raise Unavailable("BROKER_UNREACHABLE", action_id=action_id) from None
        if answer.status != 200:
            raise self._failure(answer)
        status = parse_status(parse_document(answer.body))
        if status.action_id != action_id:
            raise ProtocolError("UNEXPECTED_ANSWER", status=200)
        self._track(status)
        return status

    def result(self, action_id: str) -> RefundResult:
        """The released result, retrieved now under the broker's current release checks."""
        status = self.status(action_id)
        if status.result is not None:
            return status.result
        if status.state == "UNKNOWN":
            raise OutcomeUnknown("OUTCOME_UNKNOWN", status)
        if status.state in ("DENIED", "CANCELLED", "FAILED_NO_EFFECT"):
            raise ActionNotSucceeded(status.reason_code or status.state, status)
        if status.release_status == "WITHHELD":
            raise ResultWithheld("RESPONSE_WITHHELD", status)
        if status.settled and status.release_status == "NOT_APPLICABLE":
            raise NoResult("NO_RESULT", status)
        raise ResultPending(status.reason_code or "RESULT_PENDING", status)

    def wait(
        self,
        action_id: str,
        *,
        timeout: float = 30.0,
        interval: float = 0.25,
        max_interval: float = 2.0,
        until_approval_pending: bool = False,
        clock: Callable[[], float] = time.monotonic,
    ) -> ActionStatus:
        """Polls until the action settles (or awaits approval, if asked). Bounded by ``timeout``.

        Polling never continues, approves or retries an action.
        """
        deadline = clock() + timeout
        delay = interval
        while True:
            status = self.status(action_id)
            if status.settled:
                return status
            if until_approval_pending and status.state == "AWAITING_APPROVAL":
                return status
            if clock() >= deadline:
                code = "OUTCOME_UNKNOWN" if status.state == "UNKNOWN" else "NOT_SETTLED"
                raise WaitTimeout(code, status)
            self._sleep(delay)
            delay = min(delay * 2, max_interval)
