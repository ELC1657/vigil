"""The scan pipeline: read -> summarise -> detect. Shared by the CLI, reports and TUI."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from vigil.engine import Engine
from vigil.models import Detection, Event, Severity
from vigil.parsing import EventSummary, ParseStats, read_path
from vigil.parsing.reader import ProgressCallback
from vigil.rules import Rule


@dataclass(slots=True)
class ScanResult:
    stats: ParseStats
    summary: EventSummary
    detections: list[Detection]
    rules: list[Rule]
    events: list[Event] = field(default_factory=list)  # only filled when keep_events=True

    def at_least(self, severity: Severity) -> list[Detection]:
        return [d for d in self.detections if d.severity >= severity]


def run_scan(
    path: Path,
    rules: Sequence[Rule],
    progress: ProgressCallback | None = None,
    keep_events: bool = False,
    on_event: Callable[[Event], None] | None = None,
) -> ScanResult:
    """Parse everything under ``path`` and run ``rules`` over it in one streaming pass.

    ``keep_events`` holds every Event in memory, which the TUI needs for search.
    The CLI leaves it off, so memory use is the summary plus the hits.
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
    return ScanResult(
        stats=stats,
        summary=summary,
        detections=engine.finish(),
        rules=list(rules),
        events=events,
    )
