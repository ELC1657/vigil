"""The detection engine: offer every event to the rules, collect Detections.

Usage (streaming, so the full event list never has to be in memory):

    engine = Engine(rules)
    for event in events:
        engine.feed(event)
    detections = engine.finish()

Single-event rules fire inside ``feed``. Threshold and sequence rules only
*collect* candidate events in ``feed`` (events one of their selectors matches,
usually a tiny fraction of the total) and are evaluated in ``finish``, after
sorting by time. That matters because log files are not read in time order: a
folder of .evtx files from several hosts interleaves freely, and a sliding
window over unsorted events would miss bursts and sequences.

Raw records: events arrive with ``raw`` attached. The engine keeps it only on
events that end up in a Detection and clears it on everything else, so memory
stays proportional to the number of hits, not the number of events.
"""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import timedelta

from vigil.engine.postprocess import describe, event_identity, merge, suppress
from vigil.models import Detection, Event
from vigil.rules.schema import Rule, SequenceLogic, SingleLogic, ThresholdLogic


class Engine:
    def __init__(self, rules: Iterable[Rule]) -> None:
        self.rules = list(rules)
        self.detections: list[Detection] = []
        # (rule id, step) -> candidate events; step is 0, or 0/1 for a sequence's first/then
        self._candidates: dict[tuple[str, int], list[Event]] = defaultdict(list)
        # event_id -> rules that can match it; rules without an event_id filter see everything
        self._by_event_id: dict[int, list[Rule]] = defaultdict(list)
        self._any_event: list[Rule] = []
        # The same Windows event can be in two files (two exports of one log).
        # Matching events are remembered so a second copy is not counted again.
        self._first_copy: dict[tuple[str, str, int, str], Event] = {}
        self._copies: dict[int, list[str]] = defaultdict(list)  # id(event) -> other files
        # Sigma rules come in thousands; their own index narrows them down per event.
        sigma = [r for r in self.rules if r.source == "sigma"]
        self._sigma = None
        if sigma:
            from vigil.rules.sigma import SigmaIndex

            self._sigma = SigmaIndex(sigma)
        for rule in self.rules:
            if rule.source == "sigma":
                continue
            ids = _event_ids(rule)
            if ids is None:
                self._any_event.append(rule)
            else:
                for event_id in ids:
                    self._by_event_id[event_id].append(rule)

    def feed(self, event: Event) -> bool:
        """Offer one event to every relevant rule. Returns True if any rule used it."""
        matches = [
            (rule, step, reasons)
            for rule in (
                *self._by_event_id.get(event.event_id, ()),
                *self._any_event,
                *(self._sigma.candidates(event) if self._sigma is not None else ()),
            )
            for step, selector in enumerate(rule.logic.selectors)
            if (reasons := selector.test(event)) is not None
        ]
        if not matches or self._is_copy(event):
            event.raw = None
            return False
        for rule, step, reasons in matches:
            if isinstance(rule.logic, SingleLogic):
                self.detections.append(Detection(rule=rule, events=[event], reasons=reasons))
            else:
                self._candidates[(rule.id, step)].append(event)
        return True

    def _is_copy(self, event: Event) -> bool:
        key = event_identity(event)
        if key is None:
            return False
        original = self._first_copy.setdefault(key, event)
        if original is event:
            return False
        if event.source_file != original.source_file:
            self._copies[id(original)].append(event.source_file)
        return True

    def finish(self) -> list[Detection]:
        """Evaluate threshold and sequence rules; return all detections, oldest first."""
        for rule in self.rules:
            logic = rule.logic
            if isinstance(logic, ThresholdLogic):
                found = evaluate_threshold(rule, logic, self._candidates.get((rule.id, 0), []))
            elif isinstance(logic, SequenceLogic):
                firsts = self._candidates.get((rule.id, 0), [])
                thens = self._candidates.get((rule.id, 1), [])
                found = evaluate_sequence(rule, logic, firsts, thens)
            else:
                continue
            self.detections.extend(found)
        self.detections = merge(suppress(self.detections))
        for detection in self.detections:
            detection.details = describe(detection)
            detection.also_seen_in = sorted(
                {f for e in detection.events for f in self._copies.get(id(e), ())}
            )
        # Events no longer in any detection (never formed a burst, or suppressed)
        # do not need their raw record any more.
        kept = {id(e) for d in self.detections for e in d.events}
        for events in self._candidates.values():
            for event in events:
                if id(event) not in kept:
                    event.raw = None
        self._candidates.clear()
        self.detections.sort(key=lambda d: (d.first_seen, d.rule.id))
        return self.detections


def _event_ids(rule: Rule) -> frozenset[int] | None:
    """Union of the event IDs every selector of the rule is limited to (None = any)."""
    ids: set[int] = set()
    for selector in rule.logic.selectors:
        own = selector.event_ids()
        if own is None:
            return None
        ids |= own
    return frozenset(ids)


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
    reasons.append("event match: " + logic.selector.describe())
    return reasons


# --------------------------------------------------------------------------- sequence


def evaluate_sequence(
    rule: Rule, logic: SequenceLogic, firsts: list[Event], thens: list[Event]
) -> list[Detection]:
    """Pair each ``then`` event with the latest earlier ``first`` event that has the
    same join values and is at most ``window`` older.

    One Detection per first event: if a new account is added to three privileged
    groups, that is one detection holding four events, not three.
    """
    by_key: dict[tuple[str, ...], list[Event]] = defaultdict(list)
    for event in sorted(firsts, key=lambda e: e.timestamp):
        key = _join_key(event, [first for first, _ in logic.join])
        if key is not None:
            by_key[key].append(event)

    detections: dict[int, Detection] = {}
    for event in sorted(thens, key=lambda e: e.timestamp):
        key = _join_key(event, [then for _, then in logic.join])
        if key is None:
            continue
        earlier = [
            f
            for f in by_key.get(key, ())
            if f is not event and timedelta(0) <= event.timestamp - f.timestamp <= logic.window
        ]
        if not earlier:
            continue
        first = earlier[-1]  # the most recent matching first event
        detection = detections.get(id(first))
        if detection is None:
            detection = Detection(rule=rule, events=[first])
            detections[id(first)] = detection
        detection.events.append(event)

    found = list(detections.values())
    for detection in found:
        detection.reasons = _sequence_reasons(detection, logic)
        first = detection.events[0]
        detection.group = {
            name: value for name, _ in logic.join if (value := first.get(name)) is not None
        }
    return found


def _join_key(event: Event, fields: list[str]) -> tuple[str, ...] | None:
    return _group_key(event, tuple(fields))


def _sequence_reasons(detection: Detection, logic: SequenceLogic) -> list[str]:
    first, *thens = detection.events
    links = ", ".join(f"{a} -> {b}" for a, b in logic.join)
    value = ", ".join(v for a, _ in logic.join if (v := first.get(a)) is not None)
    first_reasons = logic.first.test(first) or []
    reasons = [
        f"first: event {first.event_id} at {first.timestamp:%H:%M:%S} ({'; '.join(first_reasons)})",
    ]
    for then in thens:
        then_reasons = logic.then.test(then) or []
        gap = _fmt(then.timestamp - first.timestamp)
        reasons.append(f"then: event {then.event_id} {gap} later ({'; '.join(then_reasons)})")
    reasons.append(f"linked by {links} = {value}")
    reasons.append(f"window: {_fmt(logic.window)}")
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
