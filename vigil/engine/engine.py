"""The detection engine: offer every event to the rules, collect Detections.

Usage (streaming, so the full event list never has to be in memory):

    engine = Engine(rules)
    for event in events:
        engine.feed(event)
    detections = engine.finish()

Single-event rules fire inside ``feed``. Threshold rules only *collect*
candidate events in ``feed`` (events their selector matches, usually a tiny
fraction of the total) and are evaluated in ``finish``, after sorting by time.
That matters because log files are not read in time order: a folder of .evtx
files from several hosts interleaves freely, and a sliding window over
unsorted events would miss bursts.

Raw records: events arrive with ``raw`` attached. The engine keeps it only on
events that end up in a Detection and clears it on everything else, so memory
stays proportional to the number of hits, not the number of events.
"""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import timedelta

from vigil.models import Detection, Event
from vigil.rules.schema import Rule, SingleLogic, ThresholdLogic


class Engine:
    def __init__(self, rules: Iterable[Rule]) -> None:
        self.rules = list(rules)
        self.detections: list[Detection] = []
        self._candidates: dict[str, list[Event]] = defaultdict(list)
        # event_id -> rules that can match it; rules without an event_id filter see everything
        self._by_event_id: dict[int, list[Rule]] = defaultdict(list)
        self._any_event: list[Rule] = []
        for rule in self.rules:
            ids = rule.logic.selector.match.event_ids()
            if ids is None:
                self._any_event.append(rule)
            else:
                for event_id in ids:
                    self._by_event_id[event_id].append(rule)

    def feed(self, event: Event) -> bool:
        """Offer one event to every relevant rule. Returns True if any rule used it."""
        used = False
        for rule in (*self._by_event_id.get(event.event_id, ()), *self._any_event):
            reasons = rule.logic.selector.test(event)
            if reasons is None:
                continue
            used = True
            if isinstance(rule.logic, SingleLogic):
                self.detections.append(Detection(rule=rule, events=[event], reasons=reasons))
            else:
                self._candidates[rule.id].append(event)
        if not used:
            event.raw = None
        return used

    def finish(self) -> list[Detection]:
        """Evaluate threshold rules and return all detections, oldest first."""
        kept: set[int] = {id(e) for d in self.detections for e in d.events}
        for rule in self.rules:
            if isinstance(rule.logic, ThresholdLogic):
                found = evaluate_threshold(rule, rule.logic, self._candidates.get(rule.id, []))
                self.detections.extend(found)
                kept.update(id(e) for d in found for e in d.events)
        # Candidates that never formed a burst do not need their raw record any more.
        for events in self._candidates.values():
            for event in events:
                if id(event) not in kept:
                    event.raw = None
        self._candidates.clear()
        self.detections.sort(key=lambda d: (d.first_seen, d.rule.id))
        return self.detections


# --------------------------------------------------------------------------- threshold


@dataclass(slots=True)
class _Group:
    window: deque[Event] = field(default_factory=deque)
    active: Detection | None = None


def evaluate_threshold(rule: Rule, logic: ThresholdLogic, events: list[Event]) -> list[Detection]:
    """Sliding-window correlation over one rule's candidate events.

    Per group key (e.g. one source IP) keep the events of the last ``window``.
    When the count (or distinct count) reaches the threshold, emit a Detection.
    Further matching events for that key that arrive within ``window`` of the
    last one are added to the same Detection instead of creating new ones, so a
    200-attempt spray is one detection, not twenty.
    """
    detections: list[Detection] = []
    groups: dict[tuple[str, ...], _Group] = defaultdict(_Group)
    for event in sorted(events, key=lambda e: e.timestamp):
        key = _group_key(event, logic.group_by)
        if key is None:
            continue  # cannot attribute this event to a group (e.g. no source IP)
        group = groups[key]

        if group.active is not None:
            if event.timestamp - group.active.last_seen <= logic.window:
                group.active.events.append(event)
                continue
            group.active = None

        group.window.append(event)
        while event.timestamp - group.window[0].timestamp > logic.window:
            group.window.popleft()

        if _count(group.window, logic.distinct) >= logic.threshold:
            detection = Detection(
                rule=rule,
                events=list(group.window),
                group=dict(zip(logic.group_by, key, strict=True)),
            )
            detections.append(detection)
            group.active = detection
            group.window.clear()

    for detection in detections:
        detection.reasons = _threshold_reasons(detection, logic)
    return detections


def _group_key(event: Event, fields: tuple[str, ...]) -> tuple[str, ...] | None:
    values = []
    for name in fields:
        value = event.get(name)
        if value is None:
            return None
        values.append(value.casefold())
    return tuple(values)


def _count(events: Iterable[Event], distinct: str | None) -> int:
    if distinct is None:
        return sum(1 for _ in events)
    return len({v.casefold() for e in events if (v := e.get(distinct)) is not None})


def _threshold_reasons(detection: Detection, logic: ThresholdLogic) -> list[str]:
    span = detection.last_seen - detection.first_seen
    where = ", ".join(f"{k}={v}" for k, v in detection.group.items())
    if logic.distinct:
        n = _count(detection.events, logic.distinct)
        values = sorted(
            {v for e in detection.events if (v := e.get(logic.distinct))}, key=str.lower
        )
        shown = ", ".join(values[:10]) + (
            f" (+{len(values) - 10} more)" if len(values) > 10 else ""
        )
        headline = f"{n} distinct {logic.distinct} values from {where} within {_fmt(span)}"
        detail = f"{logic.distinct}: {shown}"
    else:
        headline = f"{len(detection.events)} matching events from {where} within {_fmt(span)}"
        detail = None
    reasons = [
        headline,
        f"threshold: {logic.threshold} within {_fmt(logic.window)}",
    ]
    if detail:
        reasons.append(detail)
    reasons.append(
        "event match: " + "; ".join(c.describe() for c in logic.selector.match.conditions)
    )
    return reasons


def _fmt(delta: timedelta) -> str:
    seconds = int(delta.total_seconds())
    if seconds == 0:
        return "<1s"
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m{seconds % 60:02d}s"
    return f"{seconds // 3600}h{(seconds % 3600) // 60:02d}m"
