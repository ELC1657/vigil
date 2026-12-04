"""The scan pipeline: read -> summarise -> detect -> group. Shared by the CLI, reports and TUI."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from vigil.engine import Engine, group_repeats
from vigil.incidents import DEFAULT_WINDOW, build_incidents
from vigil.models import Detection, Event, Incident, Severity
from vigil.parsing import EventSummary, ParseStats, read_path
from vigil.parsing.reader import ProgressCallback
from vigil.rules import Rule


@dataclass(slots=True)
class ScanResult:
    stats: ParseStats
    summary: EventSummary
    detections: list[Detection]
    rules: list[Rule]
    incidents: list[Incident] = field(default_factory=list)  # 2+ different rules each
    events: list[Event] = field(default_factory=list)  # only filled when keep_events=True

    def at_least(self, severity: Severity) -> list[Detection]:
        return [d for d in self.detections if d.severity >= severity]

    def incidents_at_least(self, severity: Severity) -> list[Incident]:
        return [i for i in self.incidents if i.severity >= severity]


def run_scan(
    path: Path,
    rules: Sequence[Rule],
    progress: ProgressCallback | None = None,
    keep_events: bool = False,
    on_event: Callable[[Event], None] | None = None,
    incident_window: timedelta = DEFAULT_WINDOW,
) -> ScanResult:
    """Parse everything under ``path`` and run ``rules`` over it in one streaming pass.

    ``keep_events`` holds every Event in memory, which the TUI needs for search.
    The CLI leaves it off, so memory use is the summary plus the hits.

    Incidents are built from every detection, before any severity filter, so a
    low detection can still be part of (and shown inside) a high incident.
    """
    stats = ParseStats()
    summary = EventSummary()
    engine = Engine(rules)
    events: list[Event] = []
    for event in read_path(path, stats, progress=progress, keep_raw=True):
        summary.add(event)
        engine.feed(event)
        if keep_events:
            events.append(event)
        if on_event is not None:
            on_event(event)
    # Repeats are grouped with the same window incidents use, so a rule that keeps
    # firing on one host is one row, and never an incident on its own.
    detections = group_repeats(engine.finish(), incident_window)
    return ScanResult(
        stats=stats,
        summary=summary,
        detections=detections,
        rules=list(rules),
        incidents=build_incidents(detections, window=incident_window),
        events=events,
    )
