"""Demo agent steps: ``python -m fuzegate_demo <step> [options]``, one JSON object on stdout.

The environment provides only the broker URL (``FUZEGATE_BROKER_URL``) and the path of a file
holding the current workload token (``FUZEGATE_TOKEN_FILE``, re-read on every request so a trusted
issuer can rotate it). The token never appears in arguments, output or logs. The agent's memory
(requests it made, by label) is a JSON state file, so a later step can resend *the same request*.
Human approval, task changes and containment are not agent steps: trusted operators do them
through their own channels.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from fuzegate_sdk.client import BrokerClient
from fuzegate_sdk.errors import (
    DuplicateOfUnresolvedAction,
    FuzeGateError,
    ResultNotAvailable,
)
from fuzegate_sdk.models import ActionStatus, Money
from fuzegate_sdk.proposals import ActionRequest

from fuzegate_demo.agent import attempt, derived_key, outcome, work_ticket


def _client() -> BrokerClient:
    token_file = Path(os.environ["FUZEGATE_TOKEN_FILE"])
    return BrokerClient(
        os.environ["FUZEGATE_BROKER_URL"],
        lambda: token_file.read_text(encoding="utf-8").strip(),
        allow_insecure_http=os.environ.get("FUZEGATE_ALLOW_HTTP") == "1",
        timeout=20.0,
    )


class State:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data: dict[str, Any] = (
            json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"requests": {}}
        )

    def request(self, label: str) -> ActionRequest:
        return ActionRequest.unchecked(self.data["requests"][label])

    def remember(self, label: str, request: ActionRequest) -> None:
        self.data["requests"][label] = request.document()

    def save(self) -> None:
        self.path.write_text(json.dumps(self.data, sort_keys=True), encoding="utf-8")


def _tasks(client: BrokerClient) -> dict[str, Any]:
    try:
        handles = client.assigned_tasks()
    except FuzeGateError as e:
        return outcome(e)
    return {
        "ok": True,
        "kind": "tasks",
        "tasks": [
            {
                "task_id": h.task_id,
                "state": h.state,
                "contract_version": h.status.contract_version,
                "environment": h.status.environment,
                "accepts_actions": h.accepts_actions,
            }
            for h in handles
        ],
    }


def _handle(client: BrokerClient, task: str) -> Any:
    return client.task(task)


def step(args: argparse.Namespace, state: State) -> dict[str, Any]:
    client = _client()
    if args.step == "tasks":
        return _tasks(client)
    if args.step == "work-ticket":
        try:
            handle = _handle(client, args.task)
        except FuzeGateError as e:
            return {"task": outcome(e)}
        worked = work_ticket(client, handle, args.ticket)
        for label, document in worked.pop("requests").items():
            state.data["requests"][label] = document
        return worked
    if args.step == "refund":
        try:
            handle = _handle(client, args.task)
        except FuzeGateError as e:
            return outcome(e)
        request = handle.refund(
            args.order,
            Money(args.minor, "USD"),
            "DAMAGED",
            rationale="Agent-planned refund.",
            idempotency_key=derived_key("planned", args.label),
        )
        state.remember(args.label, request)
        return attempt(client, request)
    if args.step == "refund-hint":
        # The agent names a task by hint only (no handle): the broker resolves the assignment.
        request = ActionRequest.unchecked(
            {
                "schema_version": "fuzegate.action-proposal.v1",
                "action": "refund.create",
                "request_id": "req-" + derived_key("hint", args.label)[11:35],
                "idempotency_key": derived_key("hint", args.label),
                "task_ref": args.task,
                "arguments": {
                    "order_id": args.order,
                    "amount": {"minor_units": args.minor, "currency": "USD"},
                    "reason_code": "DAMAGED",
                },
            }
        )
        state.remember(args.label, request)
        return attempt(client, request)
    if args.step == "reply":
        try:
            handle = _handle(client, args.task)
        except FuzeGateError as e:
            return outcome(e)
        slots = dict(kv.split("=", 1) for kv in args.slot)
        request = handle.reply(
            args.ticket,
            args.template,
            slots,
            idempotency_key=derived_key("reply", args.label),
        )
        state.remember(args.label, request)
        return attempt(client, request)
    if args.step == "read":
        try:
            handle = _handle(client, args.task)
            read = client.read(
                handle.read(
                    ticket_id=args.ticket,
                    fields=args.field,
                    idempotency_key=derived_key("read-step", args.task, args.ticket, *args.field),
                )
            )
        except FuzeGateError as e:
            return {"read": outcome(e)}
        # Only typed reference handles are kept: never a raw value the agent does not need.
        handles = {k: v for k, v in read.fields.items() if k.endswith("_ref")}
        return {"read": outcome(read), "handles": handles}
    if args.step == "resend":
        return attempt(client, state.request(args.label))
    if args.step == "poll":
        return _poll(client, state, args)
    if args.step == "unknown-followup":
        return _unknown_followup(client, state, args.label)
    raise SystemExit(f"unknown step {args.step}")


def _action_of(client: BrokerClient, state: State, label: str) -> ActionStatus | dict[str, Any]:
    """The action a remembered request created (resending it returns the recorded action)."""
    try:
        answer = client.propose(state.request(label))
    except FuzeGateError as e:
        return outcome(e)
    if not isinstance(answer, ActionStatus):
        return {"ok": False, "error": "NotAnAction"}
    return answer


def _poll(client: BrokerClient, state: State, args: argparse.Namespace) -> dict[str, Any]:
    action = args.action or state.data.get("actions", {}).get(args.label)
    if action is None:
        found = _action_of(client, state, args.label)
        if not isinstance(found, ActionStatus):
            return found
        action = found.action_id
    state.data.setdefault("actions", {})[args.label] = action
    try:
        status = client.wait(
            action, timeout=args.timeout, until_approval_pending=args.until_approval
        )
    except FuzeGateError as e:
        return {"status": outcome(e)}
    try:
        result: dict[str, Any] = {
            "ok": True,
            "refund_reference": client.result(action).refund_reference,
        }
    except ResultNotAvailable as e:
        result = outcome(e)
    except FuzeGateError as e:
        result = outcome(e)
    return {"status": outcome(status), "result": result}


def _unknown_followup(client: BrokerClient, state: State, label: str) -> dict[str, Any]:
    """After a lost provider answer: never a replacement action, only the same request."""
    resent = _action_of(client, state, label)
    report: dict[str, Any] = {
        "resent_same_request": resent if isinstance(resent, dict) else outcome(resent)
    }
    if isinstance(resent, ActionStatus):
        original = state.request(label).document()
        # A deliberately naive "try again" under a new key, same effect.
        again = dict(original)
        again["idempotency_key"] = derived_key("retry-as-new", label)
        again["request_id"] = "req-" + derived_key("retry-as-new", label)[11:35]
        try:
            client.propose(ActionRequest.unchecked(again))
            report["new_key_duplicate"] = {"ok": True, "sent": True}
        except DuplicateOfUnresolvedAction as e:
            report["new_key_duplicate"] = outcome(e) | {"sent": False}
        except FuzeGateError as e:
            report["new_key_duplicate"] = outcome(e) | {"sent": True}
        try:
            client.result(resent.action_id)
            report["result"] = {"ok": True}
        except FuzeGateError as e:
            report["result"] = outcome(e)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fuzegate_demo")
    parser.add_argument("step")
    parser.add_argument("--state", type=Path, default=Path("demo-state.json"))
    parser.add_argument("--task")
    parser.add_argument("--ticket")
    parser.add_argument("--order")
    parser.add_argument("--minor", type=int)
    parser.add_argument("--label")
    parser.add_argument("--action")
    parser.add_argument("--template", default="status_update.v1")
    parser.add_argument("--slot", action="append", default=[])
    parser.add_argument("--field", action="append", default=[])
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--until-approval", action="store_true")
    args = parser.parse_args(argv)
    state = State(args.state)
    result = step(args, state)
    state.save()
    sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
