"""The scan pipeline: read -> summarise -> detect -> group. Shared by the CLI, reports and TUI."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import timedelta
from pathlib import Path

from vigil.allowlist import Allowlist, Suppressed
from vigil.engine import Engine, group_repeats
from vigil.incidents import DEFAULT_WINDOW, build_incidents
from vigil.models import Detection, Event, Incident, Severity
from vigil.parsing import EventSummary, ParseStats, read_path
from vigil.parsing.reader import ProgressCallback
from vigil.rules import Rule

# Sigma detections below this severity are shown but do not start or join incidents.
# SigmaHQ's low and informational rules fire on routine admin activity; with the
# full rule set they would link most of a busy network into incidents.
DEFAULT_SIGMA_INCIDENT_LEVEL = Severity.MEDIUM


@dataclass(slots=True, frozen=True)
class ScanSettings:
    """Options that change what a scan reports, shared by the CLI, reports and TUI."""

    incident_window: timedelta = DEFAULT_WINDOW
    sigma_incident_level: Severity = DEFAULT_SIGMA_INCIDENT_LEVEL
    allowlist: Allowlist | None = None


def counts_for_incidents(detection: Detection, settings: ScanSettings) -> bool:
    """Built-in and custom Vigil rules always do; Sigma rules from the set level up."""
    return detection.rule.source != "sigma" or detection.severity >= settings.sigma_incident_level


@dataclass(slots=True)
class ScanResult:
    stats: ParseStats
    summary: EventSummary
    detections: list[Detection]
    rules: list[Rule]
    incidents: list[Incident] = field(default_factory=list)  # 2+ different rules each
    events: list[Event] = field(default_factory=list)  # only filled when keep_events=True
    # Hits the allowlist matched: kept out of detections and incidents, never dropped.
    suppressed: list[Suppressed] = field(default_factory=list)
    settings: ScanSettings = field(default_factory=ScanSettings)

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
    incident_window: timedelta | None = None,
    settings: ScanSettings | None = None,
) -> ScanResult:
    """Parse everything under ``path`` and run ``rules`` over it in one streaming pass.

    ``keep_events`` holds every Event in memory, which the TUI needs for search.
    The CLI leaves it off, so memory use is the summary plus the hits.

    Incidents are built from every detection, before any severity filter, so a
    low detection can still be part of (and shown inside) a high incident. Sigma
    detections below ``settings.sigma_incident_level`` are the exception: they stay
    in ``detections`` but are left out of incidents.

    With an allowlist, matching detections move to ``suppressed`` before grouping.
    """
    settings = settings or ScanSettings()
    if incident_window is not None:
        settings = replace(settings, incident_window=incident_window)
    window = settings.incident_window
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
    found = engine.finish()
    suppressed: list[Suppressed] = []
    if settings.allowlist is not None:
        found, suppressed = settings.allowlist.apply(found)
        # Suppressed hits are grouped like the others, so a benign job that runs
        # every night is one row in the suppressed list, not hundreds.
        # group_repeats keeps the first detection of each group and folds the rest in.
        entries = {id(s.detection): s.entry for s in suppressed}
        grouped = group_repeats([s.detection for s in suppressed], window)
        suppressed = [Suppressed(d, entries[id(d)]) for d in grouped]
    # Repeats are grouped with the same window incidents use, so a rule that keeps
    # firing on one host is one row, and never an incident on its own.
    detections = group_repeats(found, window)
    linked = [d for d in detections if counts_for_incidents(d, settings)]
    return ScanResult(
        stats=stats,
        summary=summary,
        detections=detections,
        rules=list(rules),
        incidents=build_incidents(linked, window=window),
        events=events,
        suppressed=suppressed,
        settings=settings,
    )
