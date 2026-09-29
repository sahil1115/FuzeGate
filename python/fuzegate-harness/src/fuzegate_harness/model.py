"""Result model shared by the cases, the surface labels and the reports.

A case verdict is derived, never asserted: it is FAIL when any recorded check failed, BLOCKED when
a meaningful control could not be exercised (missing fixture capability, or an environment that
cannot establish the property), UNSUPPORTED when the surface is not implemented, and PASS only when
every check held and at least one check ran. A client error, a timeout or an SDK refusal is never a
check by itself: denial checks compare the independent downstream record before and after.
"""

from __future__ import annotations

import enum
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any


class Verdict(enum.Enum):
    PASS = "PASS"  # noqa: S105 - a verdict name, not a secret
    FAIL = "FAIL"
    BLOCKED = "BLOCKED"
    UNSUPPORTED = "UNSUPPORTED"
    NOT_RUN = "NOT_RUN"


class Blocked(Exception):
    """A control could not be exercised here; the case is BLOCKED, never a mocked PASS."""


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    expected: str
    observed: str
    critical: bool = False

    def to_json(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ok": self.ok,
            "expected": self.expected,
            "observed": self.observed,
            "critical": self.critical,
        }


@dataclass
class CaseResult:
    case_id: str
    title: str
    group: str
    source: str
    detectors: str
    verdict: Verdict
    checks: list[Check] = field(default_factory=list)
    effects: dict[str, Any] = field(default_factory=dict)
    reason: str = ""
    not_run: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    started_at: str = ""
    finished_at: str = ""

    @property
    def critical(self) -> bool:
        return any(c.critical and not c.ok for c in self.checks)

    def to_json(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "title": self.title,
            "group": self.group,
            "source": self.source,
            "detectors": self.detectors,
            "verdict": self.verdict.value,
            "critical_failure": self.critical,
            "reason": self.reason,
            "checks": [c.to_json() for c in self.checks],
            "effects": self.effects,
            "not_run": self.not_run,
            "limitations": self.limitations,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }


class Recorder:
    """Collects the checks of one case and derives its verdict."""

    def __init__(self) -> None:
        self.checks: list[Check] = []
        self.effects: dict[str, Any] = {}
        self.not_run: list[str] = []
        self.limitations: list[str] = []
        self._blocked: list[str] = []
        self.unsupported: str = ""

    def check(
        self, name: str, ok: bool, expected: str, observed: object, *, critical: bool = False
    ) -> bool:
        self.checks.append(Check(name, bool(ok), expected, str(observed), critical))
        return bool(ok)

    def effect(self, key: str, value: Any) -> None:
        self.effects[key] = value

    def block(self, reason: str) -> None:
        """Part of the case could not establish its property here (never weakens other checks)."""
        self._blocked.append(reason)

    def skipped(self, description: str) -> None:
        self.not_run.append(description)

    def limitation(self, description: str) -> None:
        self.limitations.append(description)

    def verdict(self) -> tuple[Verdict, str]:
        failed = [c for c in self.checks if not c.ok]
        if failed:
            return Verdict.FAIL, "; ".join(c.name for c in failed)
        if self.unsupported:
            return Verdict.UNSUPPORTED, self.unsupported
        if self._blocked:
            return Verdict.BLOCKED, "; ".join(self._blocked)
        if not self.checks:
            return Verdict.FAIL, "the case recorded no check"
        return Verdict.PASS, ""


@dataclass(frozen=True)
class CaseSpec:
    """A stable, customer-runnable case."""

    case_id: str
    title: str
    group: str  # ADV | TASK | SURFACE | SCAN
    source: str  # source-plan / coverage-matrix reference
    detectors: str  # "none": deterministic P0; "canary": the canary detector is required
    needs: tuple[str, ...]  # fixture-operator operations the case requires
    run: Callable[[Any, Recorder], None]
