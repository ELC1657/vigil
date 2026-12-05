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

Order matters for rules marked ``covers_tracks`` (clearing logs). An attacker
clears logs after acting, so a log clear that comes after another detection in
the incident counts normally: covering tracks is a tactic of its own. A log clear
that comes before all the others is usually someone preparing a host (in the
public samples, researchers clearing the log before recording); it stays linked,
but is marked as preceding activity and its tactic does not count toward the
raise.

IDs come from the incident's first-seen time (INC-20190511-171006), so they sort
in time order and do not change when other incidents appear or disappear, e.g.
after a rule change. Two incidents starting in the same second get -2, -3, ...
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
    incidents.sort(key=lambda inc: (inc.first_seen, inc.detections[0].rule.id, inc.hosts))
    _assign_ids(incidents)
    return incidents


def _assign_ids(incidents: list[Incident]) -> None:
    used: Counter[str] = Counter()
    for incident in incidents:
        base = "INC-" + incident.first_seen.strftime("%Y%m%d-%H%M%S")
        used[base] += 1
        incident.id = base if used[base] == 1 else f"{base}-{used[base]}"


def story(incident: Incident) -> str:
    """Rule IDs in time order, runs collapsed, preceding activity marked.

    'event-log-cleared (preceding activity) -> pass-the-hash-seclogo -> lsass-memory-access'
    """
    steps: list[tuple[str, int]] = []  # (label, how many in a row)
    for detection in incident.detections:
        label = detection.rule.label
        if incident.precedes(detection):
            label += " (preceding activity)"
        if steps and steps[-1][0] == label:
            steps[-1] = (label, steps[-1][1] + 1)
        else:
            steps.append((label, 1))
    return " -> ".join(label if n == 1 else f"{label} (x{n})" for label, n in steps)


def _make_incident(detections: list[Detection], link_counts: Counter[str]) -> Incident:
    detections.sort(key=lambda d: (d.first_seen, d.rule.id))
    preceding = _preceding(detections)
    tactics: list[str] = []
    for detection in detections:
        tactic = detection.rule.primary_tactic
        if tactic and tactic not in tactics and not any(p is detection for p in preceding):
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
    covering = [
        d for d in detections if d.rule.covers_tracks and not any(p is d for p in preceding)
    ]
    if covering:
        reason += f"; {covering[0].rule.label} after the activity (covering tracks)"
    if preceding:
        reason += (
            f"; {preceding[0].rule.label} before the activity (preceding activity, "
            "not counted toward the raise)"
        )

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
        preceding=preceding,
    )


def _preceding(detections: list[Detection]) -> list[Detection]:
    """covers_tracks detections that start before every other kind of detection.

    One that comes after at least one other detection is covering tracks and counts.
    An incident made only of covers_tracks rules has nothing to precede.
    """
    others = [d.first_seen for d in detections if not d.rule.covers_tracks]
    if not others:
        return []
    first_other = min(others)
    return [d for d in detections if d.rule.covers_tracks and d.first_seen < first_other]
