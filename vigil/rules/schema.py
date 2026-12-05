"""In-memory form of a detection rule, after the YAML has been validated."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from vigil.engine.matcher import EventTest, Selector
from vigil.models import Severity, Technique


@dataclass(slots=True, frozen=True)
class SingleLogic:
    """Fires once for every event the selector matches."""

    selector: EventTest

    @property
    def selectors(self) -> tuple[EventTest, ...]:
        return (self.selector,)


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

    @property
    def selectors(self) -> tuple[Selector, ...]:
        return (self.selector,)


@dataclass(slots=True, frozen=True)
class SequenceLogic:
    """Fires when a ``first`` event is followed by a ``then`` event for the same entity.

    ``join`` pairs a field of the first event with a field of the second, because
    Windows often names the same thing differently in related events: the account
    created in 4720 is ``TargetSid``, the same account added to a group in 4732
    is ``MemberSid``. All pairs must be equal (case-insensitive), and the second
    event must come no later than ``window`` after the first.
    """

    first: Selector
    then: Selector
    join: tuple[tuple[str, str], ...]  # (field on first, field on then)
    window: timedelta

    @property
    def selectors(self) -> tuple[Selector, ...]:
        return (self.first, self.then)


Logic = SingleLogic | ThresholdLogic | SequenceLogic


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
    details: str | None = None  # template for the key evidence, see engine/details.py
    suppresses: tuple[str, ...] = ()  # rule IDs whose detections on the same events are dropped
    # Activity that hides earlier activity (clearing logs). In an incident it only
    # counts when it comes after other detections; before them it is marked as
    # preceding activity and left out of the severity raise. See incidents/grouping.py.
    covers_tracks: bool = False
    # Where the rule comes from: "builtin" (Vigil's YAML format, built-in or --rules)
    # or "sigma" (a Sigma rule; ``id`` is then the Sigma rule's UUID).
    source: str = "builtin"
    # Extra facts shown in the detail view and reports, e.g. Sigma author, status, logsource.
    meta: tuple[tuple[str, str], ...] = ()
    path: Path | None = field(default=None, compare=False)

    @property
    def label(self) -> str:
        """How the rule is named in tables and stories. Sigma rules are always marked."""
        return f"sigma: {self.title}" if self.source == "sigma" else self.id

    @property
    def kind(self) -> str:
        if isinstance(self.logic, ThresholdLogic):
            return "threshold"
        if isinstance(self.logic, SequenceLogic):
            return "sequence"
        return "single"

    @property
    def primary_tactic(self) -> str:
        """The tactic this rule is mainly evidence of: the first one listed.

        A technique can serve several tactics (a scheduled task is execution,
        persistence and privilege escalation). Incidents count each detection once,
        by its primary tactic, so a single detection cannot look like a multi-stage attack.
        Empty for a Sigma rule without ATT&CK tactic tags.
        """
        for technique in self.techniques:
            if technique.tactics:
                return technique.tactics[0]
        return ""

    @property
    def tactics(self) -> tuple[str, ...]:
        seen: dict[str, None] = {}
        for technique in self.techniques:
            for tactic in technique.tactics:
                seen.setdefault(tactic)
        return tuple(seen)
