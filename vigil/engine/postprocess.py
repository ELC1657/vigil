"""Clean up raw detections before they are shown: suppression, merging, details.

Run in this order by Engine.finish():

1. suppress  A rule can name rules it makes redundant (``suppresses:``). When the
             suppressing rule fired on every event of a suppressed detection,
             that detection is dropped, e.g. no low "service installed" next to
             a high "service installed with a suspicious command" for one event.
2. merge     Single-event detections of the same rule, on the same host, for the
             same accounts and process, less than MERGE_WINDOW apart, become one
             detection (Mimikatz asking for three replication rights in the same
             second is one DCSync, not three).
3. describe  Fill in each detection's one-line ``details`` evidence.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from datetime import timedelta

from vigil.engine.details import render
from vigil.models import Detection, Event
from vigil.rules.schema import SequenceLogic, SingleLogic, ThresholdLogic

MERGE_WINDOW = timedelta(seconds=60)


def suppress(detections: list[Detection]) -> list[Detection]:
    covered: dict[str, set[int]] = defaultdict(set)  # suppressed rule id -> covered event ids
    for detection in detections:
        for target in detection.rule.suppresses:
            covered[target].update(id(e) for e in detection.events)
    if not covered:
        return detections
    return [
        d
        for d in detections
        if not (d.rule.id in covered and all(id(e) in covered[d.rule.id] for e in d.events))
    ]


def merge(detections: list[Detection], window: timedelta = MERGE_WINDOW) -> list[Detection]:
    merged: list[Detection] = []
    open_: dict[tuple[str, ...], Detection] = {}
    for detection in sorted(detections, key=lambda d: d.first_seen):
        if not isinstance(detection.rule.logic, SingleLogic):
            merged.append(detection)
            continue
        key = _merge_key(detection)
        current = open_.get(key)
        if current is not None and detection.first_seen - current.last_seen <= window:
            current.events.extend(detection.events)
            continue
        open_[key] = detection
        merged.append(detection)
    for detection in merged:
        if isinstance(detection.rule.logic, SingleLogic) and len(detection.events) > 1:
            span = detection.last_seen - detection.first_seen
            detection.reasons.append(
                f"{len(detection.events)} matching events merged: same host, accounts and "
                f"process within {int(span.total_seconds())}s"
            )
    return merged


def describe(detection: Detection) -> str:
    rule, logic = detection.rule, detection.rule.logic
    if isinstance(logic, SequenceLogic):
        first, *then = detection.events
        return render(rule.details, first, then) if rule.details else ""
    if isinstance(logic, ThresholdLogic) and not rule.details:
        return _threshold_summary(detection, logic)
    if not rule.details:
        return ""
    template = rule.details
    values = _unique(render(template, e) for e in detection.events)
    shown = "; ".join(values[:3])
    return shown + (f" (+{len(values) - 3} more)" if len(values) > 3 else "")


def _merge_key(detection: Detection) -> tuple[str, ...]:
    event = detection.events[0]
    return (
        detection.rule.id,
        event.computer.lower(),
        ",".join(sorted(u.lower() for u in detection.users)),
        (event.process or "").lower(),
    )


def _threshold_summary(detection: Detection, logic: ThresholdLogic) -> str:
    where = ", ".join(f"{k}={v}" for k, v in detection.group.items())
    if logic.distinct is None:
        return f"{where}: {len(detection.events)} events"
    values = _unique(e.get(logic.distinct) for e in detection.events)
    shown = ", ".join(values[:5]) + (f" +{len(values) - 5}" if len(values) > 5 else "")
    return f"{where}: {len(values)} {logic.distinct} ({shown})"


def _unique(values: Iterable[str | None]) -> list[str]:
    seen: dict[str, str] = {}
    for value in values:
        if value:
            seen.setdefault(value.lower(), value)
    return list(seen.values())


def event_identity(event: Event) -> tuple[str, str, int, str] | None:
    """What makes two records the same Windows event, even when found in two files."""
    if event.record_id is None:
        return None
    return (event.computer.lower(), event.channel, event.record_id, event.timestamp.isoformat())
