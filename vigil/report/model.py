"""What goes into a report, gathered once and rendered as Markdown or HTML."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from vigil import __version__
from vigil.allowlist import Suppressed
from vigil.coverage import Cell, build_matrix
from vigil.incidents import story
from vigil.models import Detection, Event, Incident, Severity
from vigil.scan import ScanResult
from vigil.text import rule_count

MAX_EVENTS_PER_DETECTION = 25  # in an incident timeline; the detection row has the full count
DETAILS_LENGTH = 240  # characters of evidence per detection; `vigil scan --json` has it all

LIMITATIONS = (
    "Offline only: Vigil reads exported .evtx files. It is not a SIEM and does not "
    "replace one: no live collection, alerting or long-term storage.",
    "Rule coverage is limited to the {rules} loaded. Activity without a rule is not "
    "detected, and the absence of a detection is not evidence that nothing happened.",
    "Detections need the right logging. Sysmon rules need Sysmon; most Security log "
    "rules need the matching audit policy.",
    "Incidents are linked by shared host, account, source IP or logon session within "
    "{window}. On busy servers such as domain controllers, a link through the host "
    "alone can group unrelated alerts: check each incident's 'linked by' list.",
    "A log clear before the rest of an incident is shown as preceding activity and does "
    "not raise its severity; one after it counts as covering tracks.",
    "The rules were validated on public lab datasets, not on production logs.",
)

SIGMA_LIMITATION = (
    "Sigma rules (marked 'sigma:') run on Vigil's own Sigma loader, not a SIEM backend. "
    "Rules using unsupported features were skipped (`vigil rules --sigma PATH` lists them), "
    "field names follow Sysmon (with a mapping for Security 4688), and community rules "
    "have not been reviewed for this data: expect more false positives than from the "
    "built-in rules. Sigma detections below {level} severity are listed but do not "
    "create or join incidents (`--sigma-incident-level`)."
)

ALLOWLIST_LIMITATION = (
    "Hits matching the allowlist `{path}` are not counted as detections or used for "
    "incidents. They are listed under 'Suppressed by allowlist' with the entry that "
    "matched: review that list, because an allowlist that is too broad hides real activity."
)


@dataclass(slots=True)
class TimelineRow:
    when: datetime
    detection: Detection
    event: Event | None  # None: a row saying how many more events were left out
    hidden: int = 0
    preceding: bool = False


@dataclass(slots=True)
class IncidentSection:
    incident: Incident
    story: str
    timeline: list[TimelineRow] = field(default_factory=list)


@dataclass(slots=True)
class Report:
    source: str
    generated: datetime
    version: str
    result: ScanResult
    floor: Severity
    window: str
    detections: list[Detection]
    incidents: list[IncidentSection]
    matrix: dict[str, list[Cell]]
    limitations: list[str]

    @property
    def by_severity(self) -> Counter[Severity]:
        return Counter(d.severity for d in self.detections)

    @property
    def suppressed(self) -> list[Suppressed]:
        return self.result.suppressed

    @property
    def allowlist_used(self) -> bool:
        return self.result.settings.allowlist is not None

    @property
    def techniques_seen(self) -> int:
        return len(
            {c.technique.id for cells in self.matrix.values() for c in cells if c.detections}
        )

    @property
    def techniques_covered(self) -> int:
        return len({c.technique.id for cells in self.matrix.values() for c in cells})


def build_report(
    result: ScanResult,
    source: Path | str,
    floor: Severity = Severity.LOW,
    window: str = "1h",
) -> Report:
    incidents = [
        IncidentSection(incident=i, story=story(i), timeline=timeline(i))
        for i in result.incidents_at_least(floor)
    ]
    return Report(
        source=str(source),
        generated=datetime.now(UTC),
        version=__version__,
        result=result,
        floor=floor,
        window=window,
        detections=result.at_least(floor),
        incidents=incidents,
        matrix=build_matrix(result.rules, result.detections),
        limitations=_limitations(result, window),
    )


def _limitations(result: ScanResult, window: str) -> list[str]:
    texts = [text.format(rules=rule_count(result.rules), window=window) for text in LIMITATIONS]
    if any(rule.source == "sigma" for rule in result.rules):
        texts.append(SIGMA_LIMITATION.format(level=result.settings.sigma_incident_level.label))
    allowlist = result.settings.allowlist
    if allowlist is not None:
        texts.append(ALLOWLIST_LIMITATION.format(path=allowlist.path or "given"))
    return texts


def timeline(incident: Incident) -> list[TimelineRow]:
    """Every event of the incident in time order, capped per detection."""
    rows: list[TimelineRow] = []
    for detection in incident.detections:
        preceding = incident.precedes(detection)
        events = sorted(detection.events, key=lambda e: e.timestamp)
        for event in events[:MAX_EVENTS_PER_DETECTION]:
            rows.append(TimelineRow(event.timestamp, detection, event, preceding=preceding))
        if len(events) > MAX_EVENTS_PER_DETECTION:
            rows.append(
                TimelineRow(
                    events[-1].timestamp,
                    detection,
                    None,
                    hidden=len(events) - MAX_EVENTS_PER_DETECTION,
                    preceding=preceding,
                )
            )
    rows.sort(key=lambda r: (r.when, r.event is None))
    return rows
