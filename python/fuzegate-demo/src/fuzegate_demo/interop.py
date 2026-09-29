"""Interop driver: ``python -m fuzegate_demo.interop`` reads a JSON list of steps on stdin and
writes one normalized outcome per step as a JSON list. The TypeScript driver
(typescript/sdk/interop/driver.ts) and the Java raw-HTTP client produce the same shape, so the
Java interoperability test can compare what the broker answered through each channel.

Steps: ``{"op": "tasks"}``, ``{"op": "propose", "document": {...}}`` (sent exactly as given, so the
three channels send the same request), ``{"op": "status", "of": <index of a propose step>}``.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from fuzegate_sdk.client import BrokerClient
from fuzegate_sdk.errors import FuzeGateError
from fuzegate_sdk.models import ActionStatus, SupportReadResult
from fuzegate_sdk.proposals import ActionRequest


def normalized(value: ActionStatus | SupportReadResult | FuzeGateError | list[Any]) -> Any:
    if isinstance(value, FuzeGateError):
        return {
            "kind": "error",
            "category": value.category,
            "code": value.code,
            "status": value.status,
        }
    if isinstance(value, SupportReadResult):
        return {
            "kind": "read",
            "task_id": value.task_id,
            "resource_id": value.resource_id,
            "fields": sorted(value.fields),
        }
    if isinstance(value, ActionStatus):
        return {
            "kind": "status",
            "state": value.state,
            "release_status": value.release_status,
            "reason_code": value.reason_code,
            "has_result": value.result is not None,
        }
    return {"kind": "tasks", "tasks": value}


def run(client: BrokerClient, steps: list[dict[str, Any]]) -> list[Any]:
    out: list[Any] = []
    actions: dict[int, str] = {}
    for index, step in enumerate(steps):
        try:
            if step["op"] == "tasks":
                handles = client.assigned_tasks()
                out.append(
                    normalized(
                        [
                            {"task_id": h.task_id, "state": h.state, "accepts": h.accepts_actions}
                            for h in handles
                        ]
                    )
                )
            elif step["op"] == "propose":
                answer = client.propose(ActionRequest.unchecked(step["document"]))
                if isinstance(answer, ActionStatus):
                    actions[index] = answer.action_id
                out.append(normalized(answer))
            elif step["op"] == "status":
                out.append(normalized(client.status(actions[step["of"]])))
            else:
                out.append({"kind": "unsupported-step"})
        except FuzeGateError as e:
            out.append(normalized(e))
    return out


def main() -> int:
    token_file = Path(os.environ["FUZEGATE_TOKEN_FILE"])
    client = BrokerClient(
        os.environ["FUZEGATE_BROKER_URL"],
        lambda: token_file.read_text(encoding="utf-8").strip(),
        allow_insecure_http=os.environ.get("FUZEGATE_ALLOW_HTTP") == "1",
        timeout=20.0,
        max_attempts=1,
    )
    steps = json.loads(sys.stdin.read())
    sys.stdout.write(json.dumps(run(client, steps), sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
