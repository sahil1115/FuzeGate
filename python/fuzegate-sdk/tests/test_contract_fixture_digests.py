"""Cross-language check of the shared contract fixtures (not an SDK feature).

Recomputes the golden digests in contracts/fixtures/v1/digests.json with an independent Python
implementation of the documented rule: SHA-256(domain tag + LF + RFC 8785 canonical JSON). For
the fixtures' value space (ASCII member names, integers, no floats) RFC 8785 equals json.dumps with
sorted keys, compact separators and ensure_ascii=False. Agreement with the Java implementation
shows the digest definition is reproducible, not an artifact of one implementation. Python clients
never treat these digests as authority; the Java service recomputes everything (docs/contracts.md).
"""

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

FIXTURES = Path(__file__).resolve().parents[3] / "contracts" / "fixtures" / "v1"


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(tag: str, value: Any) -> str:
    return "sha256:" + hashlib.sha256(tag.encode("ascii") + b"\n" + canonical(value)).hexdigest()


def golden() -> dict[str, str]:
    data: dict[str, str] = json.loads((FIXTURES / "digests.json").read_text(encoding="utf-8"))
    return data


def proposal_keys() -> list[str]:
    return sorted(k for k in golden() if k.endswith("#request_digest"))


@pytest.mark.parametrize("key", proposal_keys())
def test_request_digest_matches_java(key: str) -> None:
    path = FIXTURES / key.split("#")[0]
    proposal = json.loads(path.read_text(encoding="utf-8"))
    members = ("schema_version", "action", "task_ref", "arguments")
    material = {k: proposal[k] for k in members if k in proposal}
    assert digest("fuzegate:action-request:v1", material) == golden()[key]


def test_task_contract_digest_matches_java() -> None:
    key = "task-contract/valid/customer-a-sandbox-refund.json#contract_digest"
    contract = json.loads((FIXTURES / key.split("#")[0]).read_text(encoding="utf-8"))
    assert digest("fuzegate:task-contract:v1", contract) == golden()[key]


def test_digests_are_domain_separated() -> None:
    value = {"a": 1}
    assert digest("fuzegate:action:v1", value) != digest("fuzegate:approval-envelope:v1", value)
