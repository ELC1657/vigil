"""Engine behaviour: rule indexing, threshold windows, burst merging, raw handling."""

from __future__ import annotations

import pytest

from tests.conftest import make_event
from vigil.engine import Engine
from vigil.rules import parse_rule

ATTACK = [{"technique": "T1110", "name": "Brute Force", "tactic": "credential-access"}]


def rule(logic: dict, rule_id: str = "r"):
    return parse_rule(
        {
            "id": rule_id,
            "title": "t",
            "description": "d",
            "severity": "high",
            "attack": ATTACK,
            "logic": logic,
        }
    )


def spray_rule(threshold: int = 3, window: str = "5m"):
    return rule(
        {
            "type": "threshold",
            "match": {"event_id": "4625"},
            "group_by": "source_ip",
            "distinct": "target_user",
            "threshold": str(threshold),
            "window": window,
        }
    )


def fail(user: str, seconds: float, ip: str = "10.0.0.66"):
    return make_event(4625, seconds=seconds, TargetUserName=user, IpAddress=ip, LogonType=3)


def run(rules, events):
    engine = Engine(rules if isinstance(rules, list) else [rules])
    for event in events:
        engine.feed(event)
    return engine.finish()


def test_single_rule_fires_per_event_with_reasons():
    r = rule({"match": {"event_id": "4624", "logon_type": "9"}})
    hits = run(
        r,
        [
            make_event(4624, LogonType=9),
            make_event(4624, LogonType=3),
            make_event(4624, LogonType=9),
        ],
    )
    assert len(hits) == 2
    assert hits[0].reasons == ["event_id = 4624", "logon_type = 9"]


def test_threshold_fires_at_threshold_not_below():
    assert run(spray_rule(3), [fail("a", 0), fail("b", 10)]) == []
    hits = run(spray_rule(3), [fail("a", 0), fail("b", 10), fail("c", 20)])
    assert len(hits) == 1
    assert hits[0].group == {"source_ip": "10.0.0.66"}
    assert hits[0].reasons[0].startswith("3 distinct target_user values from source_ip=10.0.0.66")


def test_distinct_ignores_repeats_of_the_same_account():
    events = [fail("a", 0), fail("a", 1), fail("A", 2), fail("b", 3)]  # case-insensitive
    assert run(spray_rule(3), events) == []


def test_events_outside_the_window_do_not_count():
    events = [fail("a", 0), fail("b", 200), fail("c", 400)]  # a..c spans 400s > 5m
    assert run(spray_rule(3, "5m"), events) == []
    assert len(run(spray_rule(3, "10m"), events)) == 1


def test_window_boundary_is_inclusive():
    assert len(run(spray_rule(2, "60s"), [fail("a", 0), fail("b", 60)])) == 1
    assert run(spray_rule(2, "60s"), [fail("a", 0), fail("b", 61)]) == []


def test_unsorted_input_is_handled():
    # Files are not read in time order; the engine sorts candidates itself.
    events = [fail("c", 20), fail("a", 0), fail("b", 10)]
    hits = run(spray_rule(3), events)
    assert len(hits) == 1
    assert [e.target_user for e in hits[0].events] == ["a", "b", "c"]


def test_groups_are_separate():
    events = [fail("a", 0, "1.1.1.1"), fail("b", 1, "2.2.2.2"), fail("c", 2, "1.1.1.1")]
    assert run(spray_rule(3), events) == []


def test_continuing_burst_extends_one_detection():
    events = [fail(f"user{i}", i * 30) for i in range(20)]  # 20 accounts, 30s apart
    hits = run(spray_rule(3), events)
    assert len(hits) == 1
    assert len(hits[0].events) == 20


def test_a_new_burst_after_a_quiet_gap_is_a_new_detection():
    first = [fail(f"u{i}", i) for i in range(3)]
    second = [fail(f"v{i}", 3600 + i) for i in range(3)]
    assert len(run(spray_rule(3), first + second)) == 2


def test_events_without_the_group_field_are_skipped():
    events = [make_event(4625, seconds=i, TargetUserName=f"u{i}", IpAddress="-") for i in range(5)]
    assert run(spray_rule(3), events) == []


def test_count_mode_without_distinct():
    brute = rule(
        {
            "type": "threshold",
            "match": {"event_id": "4625"},
            "group_by": ["source_ip", "target_user"],
            "threshold": "4",
            "window": "1m",
        }
    )
    hits = run(brute, [fail("alice", i) for i in range(4)])
    assert len(hits) == 1
    assert hits[0].group == {"source_ip": "10.0.0.66", "target_user": "alice"}
    assert run(brute, [fail("alice", 0), fail("bob", 1), fail("alice", 2), fail("bob", 3)]) == []


def test_raw_kept_only_for_events_in_detections():
    single = rule({"match": {"event_id": "4624"}}, "single")
    hit, miss = make_event(4624), make_event(4688)
    lonely_candidate = fail("a", 0)  # matches the spray selector but never forms a burst
    run([single, spray_rule(3)], [hit, miss, lonely_candidate])
    assert hit.raw is not None
    assert miss.raw is None
    assert lonely_candidate.raw is None


def test_rules_are_only_offered_matching_event_ids(monkeypatch: pytest.MonkeyPatch):
    r = rule({"match": {"event_id": "4624"}})
    calls = []
    engine = Engine([r])
    original = type(r.logic.selector).test
    monkeypatch.setattr(
        type(r.logic.selector), "test", lambda self, e: calls.append(e) or original(self, e)
    )
    engine.feed(make_event(4688))
    assert calls == []


def test_detections_are_sorted_by_time():
    r = rule({"match": {"event_id": "4624"}})
    hits = run(r, [make_event(4624, seconds=50), make_event(4624, seconds=5)])
    assert hits[0].first_seen < hits[1].first_seen
