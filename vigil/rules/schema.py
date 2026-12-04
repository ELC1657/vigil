"""In-memory form of a detection rule, after the YAML has been validated."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from vigil.engine.matcher import Selector
from vigil.models import Severity, Technique


@dataclass(slots=True, frozen=True)
class SingleLogic:
    """Fires once for every event the selector matches."""

    selector: Selector


@dataclass(slots=True, frozen=True)
class ThresholdLogic:
    """Fires when enough matching events share the same group key within a window.

    With ``distinct`` set, it counts distinct values of that field (e.g. many
    *different* accounts from one IP = spraying). Without it, it counts events
    (many failures against one account = brute force).
    """

    selector: Selector
    group_by: tuple[str, ...]
    threshold: int
    window: timedelta
    distinct: str | None = None


Logic = SingleLogic | ThresholdLogic


@dataclass(slots=True, frozen=True)
class Rule:
    id: str
    title: str
    description: str
    severity: Severity
    techniques: tuple[Technique, ...]
    logic: Logic
    false_positives: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    path: Path | None = field(default=None, compare=False)

    @property
    def kind(self) -> str:
        return "threshold" if isinstance(self.logic, ThresholdLogic) else "single"

    @property
    def tactics(self) -> tuple[str, ...]:
        seen: dict[str, None] = {}
        for technique in self.techniques:
            for tactic in technique.tactics:
                seen.setdefault(tactic)
        return tuple(seen)
