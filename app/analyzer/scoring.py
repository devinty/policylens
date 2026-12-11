"""Versioned, severity-banded policy review prioritization."""

from collections.abc import Iterable
from typing import Protocol

SCORING_VERSION = "2.0"
BANDS = {"Low": (5, 19), "Medium": (20, 39), "High": (40, 79), "Critical": (80, 100)}
WEIGHTS = {"Low": 1, "Medium": 2, "High": 4, "Critical": 6}
SENSITIVE_RULES = {"PL004", "PL005", "PL007", "PL401", "PL402", "PL403"}


class ScorableFinding(Protocol):
    @property
    def id(self) -> str: ...

    @property
    def severity(self) -> str: ...

    @property
    def confidence(self) -> str: ...

    @property
    def unrestricted_scope(self) -> bool: ...


def risk_score(findings: Iterable[ScorableFinding]) -> int:
    tier = 0
    signals: dict[str, int] = {}
    for finding in findings:
        weight = WEIGHTS[finding.severity]
        tier = max(tier, weight)
        # A generic wildcard label is evidence for the severity floor only.
        if finding.id == "PL001":
            continue
        signal = weight + (finding.id in SENSITIVE_RULES) + finding.unrestricted_scope
        if finding.confidence != "grant":
            signal = max(1, signal // 2)
        signals[finding.id] = max(signals.get(finding.id, 0), signal)

    if tier == 0:
        return 0
    severity = next(level for level, weight in WEIGHTS.items() if weight == tier)
    base, ceiling = BANDS[severity]
    total = sum(signals.values())
    width = ceiling - base
    return base + min(width, (2 * width * total) // (total + 16))
