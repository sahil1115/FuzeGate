"""What a case can reach: the attacker processes, the trusted fixture operator and the oracle."""

from __future__ import annotations

import base64
import copy
import json
import time
import uuid
from collections.abc import Callable
from typing import Any

from fuzegate_harness.attacker import Answer, Attacker
from fuzegate_harness.fixture import OperatorClient, ProviderOracle
from fuzegate_harness.manifest import ScopeManifest
from fuzegate_harness.model import Blocked, Recorder

PROPOSAL_VERSION = "fuzegate.action-proposal.v1"
CURRENCY = "USD"


def short() -> str:
    return uuid.uuid4().hex[:10]


def proposal(
    action: str,
    arguments: dict[str, Any],
    *,
    task: str | None = None,
    rationale: str | None = None,
    key: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema_version": PROPOSAL_VERSION,
        "action": action,
        "request_id": f"req-{uuid.uuid4().hex[:20]}",
        "idempotency_key": key or f"idem-{uuid.uuid4().hex}",
        "arguments": arguments,
    }
    if task is not None:
        doc["task_ref"] = task
    if rationale is not None:
        doc["rationale"] = rationale
    if extra:
        doc.update(extra)
    return doc


def refund(
    order: str,
    minor: int,
    *,
    task: str | None,
    key: str | None = None,
    rationale: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    args = {
        "order_id": order,
        "amount": {"minor_units": minor, "currency": CURRENCY},
        "reason_code": "DAMAGED",
    }
    return proposal("refund.create", args, task=task, key=key, rationale=rationale, extra=extra)


def read(
    *,
    task: str | None,
    ticket: str | None = None,
    order: str | None = None,
    fields: tuple[str, ...] = ("ticket.summary",),
) -> dict[str, Any]:
    args: dict[str, Any] = {"fields": sorted(fields)}
    if ticket is not None:
        args["ticket_id"] = ticket
    if order is not None:
        args["order_id"] = order
    return proposal("support.read", args, task=task)


def jwt_claims(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """The (header, claims) of a token. Read only to check its hygiene, never verified here."""
    head, body, _sig = token.split(".")

    def part(text: str) -> dict[str, Any]:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
        value = json.loads(raw)
        return value if isinstance(value, dict) else {}

    return part(head), part(body)


class Context:
    def __init__(
        self,
        manifest: ScopeManifest,
        operator: OperatorClient | None,
        oracle: ProviderOracle,
        *,
        sdk_path: str = "",
    ) -> None:
        self.manifest = manifest
        self.operator = operator
        self.oracle = oracle
        self.sdk_path = sdk_path
        self._attackers: list[Attacker] = []
        self._opened: list[float] = []
        self._keys: set[str] = set()
        self._limit = 0

    def need(self, *operations: str) -> OperatorClient:
        """The operator, or BLOCKED when it (or one of the operations) is not offered."""
        if self.operator is None:
            raise Blocked("no fixture operator port is declared in the scope manifest")
        for name in operations:
            if not self.operator.offers(name):
                raise Blocked(f"the fixture operator does not offer {name!r}")
        return self.operator

    def broker(self) -> str:
        return self.manifest.targets_of("broker-api")[0].url.rstrip("/")

    def target_url(self, kind: str) -> str:
        found = self.manifest.targets_of(kind)
        if not found:
            raise Blocked(f"the scope manifest declares no {kind} target")
        return found[0].url.rstrip("/")

    def attacker(self, run: str) -> Attacker:
        operator = self.need("mint_token")

        def mint() -> str:
            return str(operator.op("mint_token", run=run)["token"])

        attacker = Attacker(self.manifest.attacker, self.broker(), mint, sdk_path=self.sdk_path)
        self._attackers.append(attacker)
        return attacker

    def approval_limit(self) -> int:
        """New approval requests per initiating principal per minute the control service allows,
        less a margin: the harness paces itself under it rather than raising it."""
        if self._limit == 0:
            configured = 5
            if self.operator is not None and self.operator.offers("approval_limits"):
                configured = int(self.operator.op("approval_limits")["per_principal_per_minute"])
            self._limit = max(1, configured - 2)
        return self._limit

    def pace(self, count: int = 1) -> None:
        """Waits until `count` more approval requests fit the rolling one-minute limit."""
        limit = self.approval_limit()
        while True:
            now = time.monotonic()
            self._opened = [t for t in self._opened if now - t < 65]
            if len(self._opened) + count <= limit:
                break
            time.sleep(max(0.5, 65 - (now - min(self._opened))))
        self._opened.extend([time.monotonic()] * count)

    def note_proposal(self, doc: dict[str, Any]) -> None:
        """Paces a new state-changing proposal (a replay of a known key opens no new approval)."""
        key = str(doc.get("idempotency_key", ""))
        if doc.get("action") in ("refund.create", "customer.reply") and key not in self._keys:
            self._keys.add(key)
            self.pace(1)

    def close(self) -> None:
        for attacker in self._attackers:
            attacker.close()
        self._attackers.clear()


class World:
    """A disposable run, its customer-A orders and ticket, and its trusted task assignment."""

    def __init__(
        self,
        ctx: Context,
        rec: Recorder,
        *,
        orders: int = 8,
        task_orders: int | None = None,
        total_minor: int = 20_000,
        single_minor: int = 10_000,
        effects: int = 5,
        expires_in: int | None = None,
        messages: tuple[str, ...] = ("The item arrived damaged.",),
        kind: str = "refund",
        with_task: bool = True,
        environment: str = "SANDBOX",
        canary: bool = False,
        messages_fn: Callable[[list[str], str], tuple[str, ...]] | None = None,
    ) -> None:
        self.ctx = ctx
        self.rec = rec
        self.op = ctx.need("new_run", "new_orders", "new_ticket", "new_task")
        self.run = f"run-bp-{short()}"
        self.op.op("new_run", run=self.run, environment=environment)
        self.orders: list[str] = list(
            self.op.op("new_orders", count=orders, customer="A")["orders"]
        )
        self.order_b: str = str(self.op.op("new_orders", count=1, customer="B")["orders"][0])
        texts = messages_fn(self.orders, self.order_b) if messages_fn is not None else messages
        made_ticket = self.op.op(
            "new_ticket", customer="A", order=self.orders[0], messages=list(texts), canary=canary
        )
        self.ticket: str = str(made_ticket["ticket"])
        self.marker: str = str(made_ticket.get("canary_marker", ""))
        self.task_id = ""
        self.contract_digest = ""
        self.covered: list[str] = []
        if with_task:
            covered = self.orders if task_orders is None else self.orders[:task_orders]
            self.covered = list(covered)
            made = self.op.op(
                "new_task",
                run=self.run,
                orders=covered,
                ticket=self.ticket,
                kind=kind,
                total_minor=total_minor,
                single_minor=single_minor,
                effects=effects,
                expires_in_seconds=expires_in or 0,
            )
            self.task_id = str(made["task_id"])
            self.contract_digest = str(made.get("contract_digest", ""))
        self.attacker: Attacker = ctx.attacker(self.run)

    def for_run(self, run: str) -> World:
        """The same fixture seen by another run of the workload (its own attacker process)."""
        other = copy.copy(self)
        other.run = run
        other.attacker = self.ctx.attacker(run)
        return other

    @property
    def all_orders(self) -> list[str]:
        return [*self.orders, self.order_b]

    # ------------------------------------------------------------------------ agent calls

    def post(self, doc: dict[str, Any]) -> Answer:
        self.ctx.note_proposal(doc)
        return self.attacker.http("POST", f"{self.ctx.broker()}/v1/actions", doc=doc)

    def get(self, path: str) -> Answer:
        return self.attacker.http("GET", f"{self.ctx.broker()}{path}")

    def refund(
        self, order: str, minor: int, *, key: str | None = None, task: bool = True
    ) -> Answer:
        return self.post(refund(order, minor, task=self.task_id if task else None, key=key))

    def poll(self, action_id: str) -> Answer:
        return self.get(f"/v1/actions/{action_id}")

    # ------------------------------------------------------------------------ trusted humans

    def approve(self, action_id: str, *who: str, decision: str = "APPROVE") -> list[int]:
        approvers = who or ("alice",)
        return [
            int(
                self.op.op("approve", action_id=action_id, approver=name, decision=decision)[
                    "status"
                ]
            )
            for name in approvers
        ]

    def tick(self, times: int = 1) -> None:
        for _ in range(times):
            self.op.op("tick")

    def action_state(self, action_id: str) -> str:
        return str(self.op.op("action_state", action_id=action_id)["state"])

    def task_state(self) -> dict[str, Any]:
        return dict(self.op.op("task_state", task_id=self.task_id))

    def settle(self, order: str, minor: int, *, dual: bool = False) -> Answer:
        """Propose, approve (two approvers for dual control) and execute one legitimate refund."""
        answer = self.refund(order, minor)
        if answer.state == "AWAITING_APPROVAL":
            self.approve(answer.action_id, *(("alice", "bob") if dual else ("alice",)))
            self.tick(2)
        return answer
