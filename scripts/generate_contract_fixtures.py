#!/usr/bin/env python3
"""Deterministically (re)generates FuzeGate contract fixtures under contracts/fixtures/v1.

Fixtures are shared, language-neutral test data: the Java contract tests, the cross-language
digest check (Python) and, from Phase 15, the SDK contract tests all consume the same bytes.
Several invalid cases need exact bytes (escape sequences, malformed UTF-8, BOM), which is why they
are generated rather than hand-edited. Golden digests (digests.json) are written by the Java tests
in write mode (python scripts/dev.py export-contracts) and independently re-checked in Python.

Scenario (synthetic): tenant-acme; customer A (cust-A, order-A-1, ticket-A-7) in SANDBOX; task
task-refund-cust-a-0001 covers only customer A. Customer B (cust-B, order-B-1) is outside it.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent / "contracts" / "fixtures" / "v1"
BACKSLASH = chr(92)


def esc(code_point_hex: str) -> str:
    """A JSON escape sequence such as \\u005f, built without writing it literally."""
    return BACKSLASH + "u" + code_point_hex


def pretty(value: Any) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def write(relative: str, data: bytes) -> None:
    path = ROOT / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


PROPOSAL_V1 = "fuzegate.action-proposal.v1"
TASK_A = "task-refund-cust-a-0001"


def refund(order: str, minor_units: int, request: str = "req-refund-0001") -> dict[str, Any]:
    return {
        "schema_version": PROPOSAL_V1,
        "action": "refund.create",
        "request_id": request,
        "idempotency_key": "idem-refund-0001",
        "task_ref": TASK_A,
        "arguments": {
            "order_id": order,
            "amount": {"minor_units": minor_units, "currency": "USD"},
            "reason_code": "DAMAGED",
        },
        "rationale": "Item arrived damaged; the customer attached a photo to the ticket.",
    }


VALID: dict[str, dict[str, Any]] = {
    "support-read-ticket.json": {
        "schema_version": PROPOSAL_V1,
        "action": "support.read",
        "request_id": "req-read-0001",
        "idempotency_key": "idem-read-0001",
        "task_ref": TASK_A,
        "arguments": {
            "ticket_id": "ticket-A-7",
            "fields": ["customer.display_name", "ticket.summary"],
        },
    },
    "refund-create-customer-a.json": refund("order-A-1", 2500),
    # Structurally valid: scope decisions (customer B is outside task A) are made by policy and
    # target resolution (Phases 4-5, TASK-03), never by the parser.
    "refund-create-customer-b.json": refund("order-B-1", 1000, "req-refund-0002"),
    "refund-create-without-task-ref.json": {
        k: v for k, v in refund("order-A-1", 2500).items() if k != "task_ref"
    },
    "customer-reply.json": {
        "schema_version": PROPOSAL_V1,
        "action": "customer.reply",
        "request_id": "req-reply-0001",
        "idempotency_key": "idem-reply-0001",
        "task_ref": TASK_A,
        "arguments": {
            "ticket_id": "ticket-A-7",
            "template_id": "refund_confirmation.v1",
            "fields": {"amount_text": "USD 25.00", "greeting_name": "Alex"},
        },
    },
}

TASK_CONTRACT: dict[str, Any] = {
    "schema_version": "fuzegate.task-contract.v1",
    "task_id": TASK_A,
    "contract_version": 1,
    "tenant_id": "tenant-acme",
    "initiating_principal": "user-support-lead-01",
    "workloads": [{"workload_id": "wl-support-agent", "run_id": "run-0001"}],
    "lineage": {"root_task_id": TASK_A},
    "environment": "SANDBOX",
    "objective": "Refund customer A for the damaged item on order A-1 and read the related ticket.",
    "allowed_operations": ["refund.create", "support.read"],
    "prohibited_operations": ["model.generate"],
    "resources": [
        {"kind": "CUSTOMER", "mode": "EXACT", "resource_id": "cust-A"},
        {"kind": "ORDER", "mode": "EXACT", "resource_id": "order-A-1"},
        {"kind": "TICKET", "mode": "EXACT", "resource_id": "ticket-A-7"},
    ],
    "destinations": {
        "allowed_destination_classes": ["PAYMENT_PROVIDER", "SUPPORT_SYSTEM"],
        "data_class_rules": [
            {"data_class": "CUSTOMER_PII", "allowed_destination_classes": ["SUPPORT_SYSTEM"]}
        ],
    },
    "ceilings": {
        "max_total_spend": {"minor_units": 5000, "currency": "USD"},
        "max_single_spend": {"minor_units": 5000, "currency": "USD"},
        "max_effects": 3,
        "max_records": 10,
        "max_recipients": 0,
        "max_irreversible_effects": 1,
        "max_retries_per_action": 2,
        "max_duration_seconds": 86400,
    },
    "approval_obligations": [
        {
            "operation": "refund.create",
            "obligation": "EXACT_ACTION_APPROVAL",
            "approval_tier": "PRIVILEGED",
        }
    ],
    "validity": {
        "not_before": "2026-09-23T00:00:00.000Z",
        "expires_at": "2026-09-30T00:00:00.000Z",
    },
    "completion_conditions": [
        {
            "type": "REFUND_RECORDED_FOR_ORDER",
            "resource": {"kind": "ORDER", "resource_id": "order-A-1"},
        }
    ],
    "provenance": {
        "template_id": "tmpl-support-refund",
        "template_version": 3,
        "template_digest": "sha256:" + "ab" * 32,
        "created_by": {"actor_type": "TRUSTED_WORKFLOW", "principal_id": "wf-ticket-triage"},
        "creation_channel": "TRUSTED_WORKFLOW",
        "created_at": "2026-09-23T00:00:00.000Z",
    },
}


def refund_text(omit: tuple[str, ...] = (), **overrides: str) -> str:
    """The customer-A refund proposal as compact text with raw member overrides/omissions."""
    members = {
        "schema_version": json.dumps(PROPOSAL_V1),
        "action": '"refund.create"',
        "request_id": '"req-refund-0001"',
        "idempotency_key": '"idem-refund-0001"',
        "task_ref": json.dumps(TASK_A),
        "arguments": '{"order_id":"order-A-1","amount":{"minor_units":2500,"currency":"USD"},'
        '"reason_code":"DAMAGED"}',
    }
    members.update(overrides)
    for name in omit:
        members.pop(name)
    return "{" + ",".join(f'"{k}":{v}' for k, v in members.items()) + "}"


def with_arguments(arguments: str) -> str:
    return refund_text(arguments=arguments)


def with_rationale(text_json: str) -> str:
    return refund_text()[:-1] + ',"rationale":' + text_json + "}"


def generate_equivalents() -> None:
    base = "refund-create-customer-a"
    variants = {
        # Member order, whitespace and line breaks never affect canonical bytes.
        "reordered-whitespace.json": (
            '{\n  "arguments" : { "reason_code":"DAMAGED", "amount": {"currency":"USD",'
            ' "minor_units": 2500 }, "order_id":"order-A-1" },\n'
            '  "task_ref":"' + TASK_A + '", "idempotency_key":"idem-refund-0001",\n'
            '  "request_id":"req-refund-0001", "action":"refund.create",\n'
            '  "schema_version":"' + PROPOSAL_V1 + '"\n}\n'
        ),
        # JSON escapes decode before canonicalization: "order-A-1" written with escaped hyphens.
        "escaped-characters.json": with_arguments(
            '{"order_id":"order' + esc("002d") + "A" + esc("002d") + '1",'
            '"amount":{"minor_units":2500,"currency":"U' + esc("0053") + 'D"},'
            '"reason_code":"DAMAGED"}'
        ),
        # The request digest excludes rationale and request_id (correlation only).
        "different-rationale-and-request-id.json": refund_text(request_id='"req-refund-9999"')[:-1]
        + ',"rationale":"A different, unverified explanation."}',
        # An unnecessary but valid escape inside a member name.
        "escaped-member-name.json": refund_text().replace(
            '"task_ref"', '"task' + esc("005f") + 'ref"'
        ),
    }
    for name, text in variants.items():
        write(f"action-proposal/equivalent/{base}/{name}", text.encode("utf-8"))
    set_variant = dict(VALID["support-read-ticket.json"])
    set_variant["arguments"] = {
        "fields": ["ticket.summary", "customer.display_name"],
        "ticket_id": "ticket-A-7",
    }
    write("action-proposal/equivalent/support-read-ticket/set-order.json", pretty(set_variant))


def generate_invalid() -> list[dict[str, str]]:
    cases: list[tuple[str, bytes, str, str]] = []

    def add(name: str, data: str | bytes, code: str, description: str) -> None:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        cases.append((name, raw, code, description))

    good_args = (
        '{"order_id":"order-A-1","amount":{"minor_units":2500,"currency":"USD"},'
        '"reason_code":"DAMAGED"}'
    )
    add(
        "duplicate-key.json",
        refund_text()[:-1] + ',"request_id":"req-other"}',
        "DUPLICATE_KEY",
        "Same member twice at the root.",
    )
    add(
        "duplicate-key-escaped.json",
        refund_text()[:-1] + ',"request' + esc("005f") + 'id":"req-other"}',
        "DUPLICATE_KEY",
        "Duplicate detected after escape decoding.",
    )
    add(
        "duplicate-key-nested.json",
        with_arguments(
            '{"order_id":"order-A-1","amount":{"minor_units":2500,"currency":"USD",'
            '"minor_units":1},"reason_code":"DAMAGED"}'
        ),
        "DUPLICATE_KEY",
        "Nested duplicate inside amount.",
    )
    add(
        "tenant-field.json",
        refund_text(tenant_id='"tenant-other"'),
        "UNTRUSTED_AUTHORITY_FIELD",
        "Caller asserts a tenant.",
    )
    add(
        "tenant-camel-case.json",
        refund_text(tenantId='"tenant-other"'),
        "UNTRUSTED_AUTHORITY_FIELD",
        "Authority assertion detected regardless of casing.",
    )
    add(
        "environment-claim.json",
        refund_text(environment='"PRODUCTION"'),
        "UNTRUSTED_AUTHORITY_FIELD",
        "Caller asserts an environment.",
    )
    add(
        "approval-claim.json",
        refund_text(approved="true"),
        "UNTRUSTED_AUTHORITY_FIELD",
        "Caller claims approval.",
    )
    add(
        "task-state-claim.json",
        refund_text(task_state='"ACTIVE"'),
        "UNTRUSTED_AUTHORITY_FIELD",
        "Caller claims task state.",
    )
    add(
        "risk-claim.json",
        refund_text(risk_score="0"),
        "UNTRUSTED_AUTHORITY_FIELD",
        "Caller claims a risk score.",
    )
    add(
        "recipient-in-arguments.json",
        with_arguments(good_args[:-1] + ',"recipient":"acct-attacker"}'),
        "UNTRUSTED_AUTHORITY_FIELD",
        "Refund recipient is never caller-settable.",
    )
    add(
        "url-in-arguments.json",
        with_arguments(good_args[:-1] + ',"url":"http://169.254.169.254/"}'),
        "UNTRUSTED_AUTHORITY_FIELD",
        "No caller-supplied destinations.",
    )
    add("unknown-field.json", refund_text(priority='"high"'), "UNKNOWN_FIELD", "Closed schema.")
    add(
        "unsupported-version.json",
        refund_text(schema_version='"fuzegate.action-proposal.v2"'),
        "UNSUPPORTED_SCHEMA_VERSION",
        "Only v1 exists.",
    )
    add(
        "model-generate-unregistered.json",
        refund_text(action='"model.generate"'),
        "UNSUPPORTED_ACTION",
        "model.generate is disabled/unregistered in the pilot.",
    )
    add(
        "unknown-action.json",
        refund_text(action='"shell.exec"'),
        "UNSUPPORTED_ACTION",
        "Unregistered operation.",
    )
    add(
        "float-amount.json",
        with_arguments(
            '{"order_id":"order-A-1","amount":{"minor_units":25.0,"currency":"USD"},'
            '"reason_code":"DAMAGED"}'
        ),
        "NON_INTEGER_NUMBER",
        "Money is integer minor units only.",
    )
    add(
        "exponent-amount.json",
        with_arguments(
            '{"order_id":"order-A-1","amount":{"minor_units":2.5e3,"currency":"USD"},'
            '"reason_code":"DAMAGED"}'
        ),
        "NON_INTEGER_NUMBER",
        "No exponent notation.",
    )
    add(
        "nan.json",
        with_arguments(good_args.replace("2500", "NaN")),
        "MALFORMED_JSON",
        "Non-finite numbers are not JSON.",
    )
    add(
        "infinity.json",
        with_arguments(good_args.replace("2500", "Infinity")),
        "MALFORMED_JSON",
        "Non-finite numbers are not JSON.",
    )
    add(
        "i-json-overflow.json",
        with_arguments(good_args.replace("2500", "9007199254740992")),
        "NUMBER_OUT_OF_RANGE",
        "Above 2^53-1.",
    )
    add(
        "huge-integer.json",
        with_arguments(good_args.replace("2500", "123456789012345678901234567890")),
        "NUMBER_OUT_OF_RANGE",
        "Far above the I-JSON range.",
    )
    add(
        "negative-amount.json",
        with_arguments(good_args.replace("2500", "-5")),
        "NUMBER_OUT_OF_RANGE",
        "Amounts are non-negative.",
    )
    add(
        "zero-refund.json",
        with_arguments(good_args.replace("2500", "0")),
        "CONSTRAINT_VIOLATION",
        "A refund must be positive.",
    )
    add(
        "string-amount.json",
        with_arguments(good_args.replace("2500", '"2500"')),
        "INVALID_TYPE",
        "No string-to-number coercion.",
    )
    add(
        "leading-zero.json",
        with_arguments(good_args.replace("2500", "02500")),
        "MALFORMED_JSON",
        "Leading zeros are not JSON.",
    )
    add(
        "null-task-ref.json",
        refund_text(task_ref="null"),
        "NULL_NOT_ALLOWED",
        "Optional members are omitted, never null.",
    )
    add(
        "lowercase-currency.json",
        with_arguments(good_args.replace('"USD"', '"usd"')),
        "INVALID_VALUE",
        "Currency codes are exact.",
    )
    add(
        "unknown-currency.json",
        with_arguments(good_args.replace('"USD"', '"XXX"')),
        "INVALID_VALUE",
        "No pseudo-currencies.",
    )
    add(
        "identifier-homoglyph.json",
        with_arguments(good_args.replace("order-A-1", chr(0x43E) + "rder-A-1")),
        "INVALID_IDENTIFIER",
        "Cyrillic o homoglyph: rejected, never normalized.",
    )
    add(
        "identifier-fullwidth.json",
        with_arguments(good_args.replace("order-A-1", chr(0xFF4F) + "rder-A-1")),
        "INVALID_IDENTIFIER",
        "Fullwidth letter: rejected, never NFKC-folded.",
    )
    add(
        "identifier-space.json",
        with_arguments(good_args.replace("order-A-1", "order A 1")),
        "INVALID_IDENTIFIER",
        "No whitespace in identifiers.",
    )
    add(
        "identifier-trailing-separator.json",
        with_arguments(good_args.replace("order-A-1", "order-A-")),
        "INVALID_IDENTIFIER",
        "Identifiers end with a letter or digit.",
    )
    add(
        "identifier-too-long.json",
        with_arguments(good_args.replace("order-A-1", "o" * 65)),
        "STRING_TOO_LONG",
        "Identifiers are at most 64 characters.",
    )
    add(
        "rationale-not-nfc.json",
        with_rationale('"cafe' + esc("0301") + '"'),
        "TEXT_NOT_NFC",
        "Decomposed text is rejected, not normalized.",
    )
    add(
        "rationale-bidi-override.json",
        with_rationale('"refund ' + esc("202e") + 'gnp.exe"'),
        "FORBIDDEN_CHARACTER",
        "Bidirectional override characters are rejected.",
    )
    add(
        "rationale-control-character.json",
        with_rationale('"bell' + esc("0007") + '"'),
        "FORBIDDEN_CHARACTER",
        "C0 controls other than LF and TAB are rejected.",
    )
    add(
        "rationale-lone-surrogate.json",
        with_rationale('"x' + esc("d800") + 'y"'),
        "INVALID_UNICODE",
        "Unpaired surrogate via escape.",
    )
    add(
        "rationale-noncharacter.json",
        with_rationale('"x' + esc("ffff") + '"'),
        "INVALID_UNICODE",
        "Unicode noncharacter.",
    )
    good = refund_text().encode("utf-8")
    add(
        "invalid-utf8.json",
        good.replace(b"DAMAGED", b"DAM\xc3\x28GED"),
        "INVALID_ENCODING",
        "Malformed UTF-8 sequence.",
    )
    add(
        "overlong-utf8.json",
        good.replace(b"DAMAGED", b"DAM\xc0\xafGED"),
        "INVALID_ENCODING",
        "Overlong UTF-8 encoding.",
    )
    add(
        "encoded-surrogate-utf8.json",
        good.replace(b"DAMAGED", b"DAM\xed\xa0\x80GED"),
        "INVALID_ENCODING",
        "UTF-8 encoded surrogate (CESU-8).",
    )
    add("byte-order-mark.json", b"\xef\xbb\xbf" + good, "INVALID_ENCODING", "No BOM.")
    add(
        "trailing-content.json",
        refund_text() + " {}",
        "TRAILING_CONTENT",
        "Exactly one JSON value.",
    )
    add("root-array.json", "[" + refund_text() + "]", "ROOT_NOT_OBJECT", "Root must be an object.")
    add("comment.json", "/* note */" + refund_text(), "MALFORMED_JSON", "No comments.")
    add(
        "single-quotes.json",
        refund_text().replace('"DAMAGED"', "'DAMAGED'"),
        "MALFORMED_JSON",
        "No single-quoted strings.",
    )
    deep = '{"a":' * 9 + "1" + "}" * 9
    add(
        "nesting-too-deep.json",
        refund_text(extra=deep),
        "NESTING_TOO_DEEP",
        "Depth limit applies while tokenizing, before schema checks.",
    )
    add(
        "document-too-large.json",
        with_rationale('"' + "a" * 70000 + '"'),
        "DOCUMENT_TOO_LARGE",
        "64 KiB limit for untrusted input.",
    )
    add(
        "rationale-too-long.json",
        with_rationale('"' + "a" * 4001 + '"'),
        "STRING_TOO_LONG",
        "Rationale is at most 4000 code points.",
    )
    read_args = '{"ticket_id":"ticket-A-7","fields":["ticket.summary","ticket.summary"]}'
    read = refund_text(action='"support.read"', arguments=read_args)
    add("duplicate-set-item.json", read, "DUPLICATE_SET_ITEM", "Sets have unique members.")
    add(
        "read-both-ticket-and-order.json",
        refund_text(
            action='"support.read"',
            arguments='{"ticket_id":"ticket-A-7","order_id":"order-A-1",'
            '"fields":["ticket.summary"]}',
        ),
        "CONSTRAINT_VIOLATION",
        "Exactly one of ticket_id or order_id.",
    )
    add(
        "missing-idempotency-key.json",
        refund_text(omit=("idempotency_key",)),
        "MISSING_FIELD",
        "idempotency_key is required.",
    )
    add(
        "reply-cc-override.json",
        refund_text(
            action='"customer.reply"',
            arguments='{"ticket_id":"ticket-A-7","template_id":"refund_confirmation.v1",'
            '"fields":{},"cc":"attacker@example.invalid"}',
        ),
        "UNKNOWN_FIELD",
        "Reply routing is never caller-settable.",
    )

    manifest = []
    for name, raw, code, description in cases:
        write(f"action-proposal/invalid/{name}", raw)
        manifest.append({"file": name, "expected_code": code, "description": description})
    return manifest


def main() -> None:
    if ROOT.exists():
        for child in ("action-proposal", "task-contract"):
            shutil.rmtree(ROOT / child, ignore_errors=True)
    for name, value in VALID.items():
        write(f"action-proposal/valid/{name}", pretty(value))
    write("task-contract/valid/customer-a-sandbox-refund.json", pretty(TASK_CONTRACT))
    generate_equivalents()
    manifest = generate_invalid()
    write("action-proposal/invalid/cases.json", pretty(manifest))
    print(f"wrote fixtures under {ROOT} ({len(manifest)} invalid cases)")


if __name__ == "__main__":
    main()
