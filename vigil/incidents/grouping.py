"""Group detections into incidents.

Two detections belong to the same incident when they share an entity (host,
account, source IP or logon session) and the later one starts no more than
``window`` after the earlier one ended. Links are transitive: if A and B share
a host and B and C share an account, A, B and C are one incident. That is what
turns "spray against the DC -> new admin account -> log cleared" into one story.

Logon sessions link with a longer window (``session_window``): events carrying
the same logon ID on the same host are one interactive or network session, which
can legitimately last hours. That is the strongest kind of link.

An incident needs at least MIN_RULES different rules. One rule firing again and
again is a repeat, not a story; the scan pipeline has already grouped repeats into
one detection row (see engine.postprocess.group_repeats), and a group of
detections that are all the same rule is not returned as an incident.

Severity: the highest detection severity, raised one level (up to critical) when
the incident covers ESCALATE_AT or more different primary tactics, i.e. it looks
like several stages of an attack rather than one action.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta

from vigil.incidents.entities import Entity, entities
from vigil.models import Detection, Incident, Severity

DEFAULT_WINDOW = timedelta(hours=1)
DEFAULT_SESSION_WINDOW = timedelta(hours=12)
ESCALATE_AT = 3
MIN_RULES = 2


class _UnionFind:
    def __init__(self, size: int) -> None:
        self.parent = list(range(size))

    def find(self, i: int) -> int:
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def union(self, a: int, b: int) -> None:
        root_a, root_b = self.find(a), self.find(b)
        if root_a != root_b:
            self.parent[max(root_a, root_b)] = min(root_a, root_b)


def build_incidents(
    detections: list[Detection],
    window: timedelta = DEFAULT_WINDOW,
    session_window: timedelta = DEFAULT_SESSION_WINDOW,
) -> list[Incident]:
    """Incidents of related detections, oldest first. Detections left out stand alone."""
    ordered = sorted(detections, key=lambda d: (d.first_seen, d.rule.id))
    groups = _UnionFind(len(ordered))
    # entity -> (index of the detection that last used it, latest end time seen for it)
    last_use: dict[Entity, tuple[int, datetime]] = {}
    links: list[tuple[int, int, Entity]] = []

    for i, detection in enumerate(ordered):
        for entity in sorted(entities(detection), key=lambda e: (e.kind, e.key)):
            ended = detection.last_seen
            previous = last_use.get(entity)
            if previous is not None:
                j, previous_end = previous
                limit = session_window if entity.kind == "session" else window
                if detection.first_seen - previous_end <= limit:
                    groups.union(i, j)
                    links.append((i, j, entity))
                ended = max(ended, previous_end)
            last_use[entity] = (i, ended)

    members: dict[int, list[int]] = defaultdict(list)
    for i in range(len(ordered)):
        members[groups.find(i)].append(i)
    link_labels: dict[int, Counter[str]] = defaultdict(Counter)
    for i, _j, entity in links:
        link_labels[groups.find(i)][entity.label] += 1

    incidents = [
        _make_incident([ordered[i] for i in indexes], link_labels[root])
        for root, indexes in members.items()
        if len({ordered[i].rule.id for i in indexes}) >= MIN_RULES
    ]
    incidents.sort(key=lambda inc: inc.first_seen)
    for number, incident in enumerate(incidents, start=1):
        incident.id = f"INC-{number:03d}"
    return incidents


def _make_incident(detections: list[Detection], link_counts: Counter[str]) -> Incident:
    detections.sort(key=lambda d: (d.first_seen, d.rule.id))
    tactics: list[str] = []
    for detection in detections:
        tactic = detection.rule.primary_tactic
        if tactic not in tactics:
            tactics.append(tactic)

    base = max(d.severity for d in detections)
    if len(tactics) >= ESCALATE_AT and base < Severity.CRITICAL:
        severity = Severity(base + 1)
        reason = (
            f"{base.label} (highest detection), raised to {severity.label}: "
            f"{len(tactics)} tactics ({', '.join(tactics)})"
        )
    else:
        severity = base
        reason = f"{base.label} (highest detection)"
        if len(tactics) >= ESCALATE_AT:
            reason += f"; spans {len(tactics)} tactics, already critical"

    links = [
        f"{label} ({count} link{'s' if count > 1 else ''})"
        for label, count in sorted(link_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    return Incident(
        id="",
        detections=detections,
        severity=severity,
        severity_reason=reason,
        tactics=tactics,
        links=links,
    )
