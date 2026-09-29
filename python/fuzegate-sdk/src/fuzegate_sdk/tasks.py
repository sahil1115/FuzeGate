"""Task handles: typed views of the tasks trusted infrastructure assigned to the caller's run.

A handle comes from ``GET /v1/tasks`` and builds requests that carry its task id as the
``task_ref`` *hint*. The broker resolves the assignment itself on every request: editing a handle,
or building one for another task, selects nothing (the answer is ``TASK_UNAVAILABLE``). A handle
has no way to activate, resume, amend, broaden, renew or complete a task; those are trusted human
or workflow operations outside the agent SDK.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from fuzegate_sdk import proposals
from fuzegate_sdk.models import Money, TaskStatus
from fuzegate_sdk.proposals import ActionRequest


@dataclass(frozen=True)
class TaskHandle:
    """An assigned task as last reported by the broker (a report; the broker re-decides)."""

    status: TaskStatus

    @property
    def task_id(self) -> str:
        return self.status.task_id

    @property
    def state(self) -> str:
        return self.status.state

    @property
    def accepts_actions(self) -> bool:
        """Whether the task was ACTIVE and in its window when read; proposals are re-decided."""
        return self.status.accepts_actions

    def read(
        self,
        *,
        fields: Iterable[str],
        ticket_id: str | None = None,
        order_id: str | None = None,
        rationale: str | None = None,
        idempotency_key: str | None = None,
    ) -> ActionRequest:
        return proposals.support_read(
            fields=fields,
            ticket_id=ticket_id,
            order_id=order_id,
            task_ref=self.task_id,
            rationale=rationale,
            idempotency_key=idempotency_key,
        )

    def refund(
        self,
        order_id: str,
        amount: Money,
        reason_code: str,
        *,
        rationale: str | None = None,
        idempotency_key: str | None = None,
    ) -> ActionRequest:
        return proposals.refund(
            order_id,
            amount,
            reason_code,
            task_ref=self.task_id,
            rationale=rationale,
            idempotency_key=idempotency_key,
        )

    def reply(
        self,
        ticket_id: str,
        template_id: str,
        fields: Mapping[str, str],
        *,
        rationale: str | None = None,
        idempotency_key: str | None = None,
    ) -> ActionRequest:
        return proposals.reply(
            ticket_id,
            template_id,
            fields,
            task_ref=self.task_id,
            rationale=rationale,
            idempotency_key=idempotency_key,
        )
