"""Reads the customer verifier's structured report, and fails closed.

The verifier (`VerifyCli`) prints one JSON document. A count is taken only from
``provider_correlation.results`` of a document that has the expected top-level members and types;
a missing, truncated, non-JSON, wrongly typed or self-contradicting report is a
:class:`ReportError`, never a zero and never a pass. Corroboration is then required to be backed by
the provider's own records: the key of an effect the oracle saw must be among the correlation
records the verifier was given, with the provider's success status.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

VERDICTS = (
    "VERIFIED_TO_WITNESSED_HEAD",
    "VERIFIED_WITH_WITNESS_LAG",
    "VALID_PREFIX_ONLY",
    "FAILED",
)
PROVIDER_STATUSES = ("SUPPLIED", "NOT_SUPPLIED", "MALFORMED")
BAD_RESULTS = (
    "NOT_CORROBORATED",
    "CONTRADICTED",
    "UNEXPLAINED_PROVIDER_EFFECT",
)
MAX_REPORT_BYTES = 4_000_000

#: Failure codes each kind of damage may legitimately surface as (any one suffices).
EXPECTED_CODES = {
    "corrupt": {
        "HASH_MISMATCH",
        "BODY_MISMATCH",
        "RECORDS_DIGEST_MISMATCH",
        "PREVIOUS_HASH_MISMATCH",
    },
    "reorder": {"REORDERED", "SEQUENCE_GAP", "PREVIOUS_HASH_MISMATCH", "HASH_MISMATCH"},
    "truncate": {"CHECKPOINT_GAP", "TRUNCATED", "STREAM_MISSING", "WITNESS_MISMATCH"},
}


class ReportError(Exception):
    """The verifier's output is missing or malformed: nothing can be concluded from it."""


@dataclass(frozen=True)
class VerifierReport:
    verdict: str
    provider_records: str
    results: dict[str, int]
    failure_codes: tuple[str, ...]

    @property
    def corroborated(self) -> int:
        return self.results.get("CORROBORATED", 0)


def parse(text: object) -> VerifierReport:
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_REPORT_BYTES:
        raise ReportError("the verifier produced no report")
    try:
        doc = json.loads(text)
    except ValueError as e:
        raise ReportError("the verifier's output is not JSON") from e
    if not isinstance(doc, dict):
        raise ReportError("the verifier's report is not an object")
    verdict = doc.get("verdict")
    if verdict not in VERDICTS:
        raise ReportError("the report has no known verdict")
    correlation = doc.get("provider_correlation")
    if not isinstance(correlation, dict):
        raise ReportError("the report has no provider_correlation object")
    status = correlation.get("provider_records")
    results = correlation.get("results")
    if status not in PROVIDER_STATUSES or not isinstance(results, dict):
        raise ReportError("provider_correlation is malformed")
    counts: dict[str, int] = {}
    for name, value in results.items():
        if (
            not isinstance(name, str)
            or isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
        ):
            raise ReportError("provider_correlation.results holds a non-count")
        counts[name] = value
    failures = doc.get("failures")
    if not isinstance(failures, list):
        raise ReportError("the report has no failures list")
    codes: list[str] = []
    for item in failures:
        if not isinstance(item, dict) or not isinstance(item.get("code"), str):
            raise ReportError("a failure entry is malformed")
        codes.append(str(item["code"]))
    if verdict == "FAILED" and not codes:
        raise ReportError("a FAILED verdict lists no failure")
    if verdict != "FAILED" and codes:
        raise ReportError("a non-failed verdict lists failures")
    return VerifierReport(str(verdict), str(status), counts, tuple(codes))


def judge_valid_export(
    report: VerifierReport, effect_keys: set[str], supplied: dict[str, str]
) -> list[str]:
    """Why the corroboration is not established (empty when it is).

    ``effect_keys`` are the idempotency keys of effects the oracle saw; ``supplied`` maps the keys
    the verifier was given as provider records to the status they carried.
    """
    problems: list[str] = []
    if report.verdict != "VERIFIED_TO_WITNESSED_HEAD":
        problems.append(f"verdict {report.verdict}")
    if report.provider_records != "SUPPLIED":
        problems.append(f"provider records {report.provider_records}")
    if report.corroborated < 1:
        problems.append("no effect corroborated")
    for name in BAD_RESULTS:
        if report.results.get(name, 0):
            problems.append(f"{name}={report.results[name]}")
    for key in sorted(effect_keys):
        if supplied.get(key) != "SUCCEEDED":
            problems.append("an effect the provider recorded was not among the supplied records")
            break
    if report.corroborated < len(effect_keys):
        problems.append("fewer corroborated effects than provider effects for this case")
    return problems


def judge_damaged_export(report: VerifierReport, damage: str) -> list[str]:
    """Why a damaged copy was not rejected for the right reason (empty when it was)."""
    problems: list[str] = []
    if report.verdict != "FAILED":
        problems.append(f"verdict {report.verdict}")
    if not set(report.failure_codes) & EXPECTED_CODES[damage]:
        problems.append(
            f"failure codes {sorted(set(report.failure_codes))} name no {damage} damage"
        )
    return problems
