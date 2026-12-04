"""Engine behaviour: rule indexing, threshold windows, burst merging, raw handling."""

from __future__ import annotations

from datetime import timedelta

import pytest

from tests.conftest import make_event
from vigil.engine import Engine, group_repeats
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
            make_event(4624, LogonType=9, TargetUserName="alice"),
            make_event(4624, LogonType=3, TargetUserName="alice"),
            make_event(4624, LogonType=9, TargetUserName="bob"),
        ],
    )
    assert len(hits) == 2  # different accounts, so not merged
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
    hits = run(r, [make_event(4624, seconds=500), make_event(4624, seconds=5)])
    assert hits[0].first_seen < hits[1].first_seen


# --------------------------------------------------------------------------- sequence


def sequence_rule(window: str = "1h"):
    return rule(
        {
            "type": "sequence",
            "first": {"match": {"event_id": "4720"}},
            "then": {"match": {"event_id": ["4728", "4732", "4756"]}},
            "join": {"TargetSid": "MemberSid"},
            "window": window,
        },
        "seq",
    )


def created(sid: str, seconds: float, name: str = "bob"):
    return make_event(
        4720, seconds=seconds, TargetUserName=name, TargetSid=sid, SubjectUserName="admin"
    )


def added(sid: str, seconds: float, group: str = "Administrators"):
    return make_event(
        4732, seconds=seconds, MemberSid=sid, TargetUserName=group, SubjectUserName="admin"
    )


SID = "S-1-5-21-1-2-3-1110"


def test_sequence_fires_when_then_follows_first_for_same_entity():
    hits = run(sequence_rule(), [created(SID, 0), added(SID, 30)])
    assert len(hits) == 1
    assert [e.event_id for e in hits[0].events] == [4720, 4732]
    assert hits[0].group == {"TargetSid": SID}
    assert any(r.startswith("linked by TargetSid -> MemberSid") for r in hits[0].reasons)
    assert any("30s later" in r for r in hits[0].reasons)


def test_sequence_needs_the_same_entity():
    assert run(sequence_rule(), [created(SID, 0), added("S-1-5-21-1-2-3-9999", 30)]) == []


def test_sequence_join_is_case_insensitive():
    assert len(run(sequence_rule(), [created(SID.lower(), 0), added(SID, 30)])) == 1


def test_sequence_needs_the_right_order():
    assert run(sequence_rule(), [added(SID, 0), created(SID, 30)]) == []


def test_sequence_respects_the_window():
    assert run(sequence_rule("1h"), [created(SID, 0), added(SID, 3601)]) == []
    assert len(run(sequence_rule("1h"), [created(SID, 0), added(SID, 3600)])) == 1


def test_sequence_same_second_counts():
    assert len(run(sequence_rule(), [created(SID, 0), added(SID, 0)])) == 1


def test_sequence_groups_follow_ups_into_one_detection():
    events = [
        created(SID, 0),
        added(SID, 10, "Administrators"),
        added(SID, 20, "Remote Desktop Users"),
    ]
    hits = run(sequence_rule(), list(reversed(events)))  # unsorted input
    assert len(hits) == 1
    assert len(hits[0].events) == 3
    assert hits[0].events[0].event_id == 4720


def test_sequence_raw_dropped_for_unpaired_candidates():
    lonely = created("S-1-5-21-1-2-3-4444", 0)
    first, then = created(SID, 0), added(SID, 5)
    run(sequence_rule(), [lonely, first, then])
    assert lonely.raw is None
    assert first.raw is not None and then.raw is not None


# --------------------------------------------------------------------------- post-processing


def lsass(source: str, seconds: float, host: str = "WS01", access: str = "0x1fffff"):
    return make_event(
        10,
        "Microsoft-Windows-Sysmon/Operational",
        seconds=seconds,
        computer=host,
        SourceImage=source,
        TargetImage=r"C:\Windows\system32\lsass.exe",
        GrantedAccess=access,
    )


def access_rule(rule_id: str = "access", severity: str = "high", match=None, **extra):
    """An LSASS-access rule for post-processing tests; extra keys go to the rule."""
    return parse_rule(
        {
            "id": rule_id,
            "title": "t",
            "description": "d",
            "severity": severity,
            "attack": ATTACK,
            "logic": {"match": {"event_id": "10", **(match or {})}},
            **extra,
        }
    )


DUMPER = r"C:\Users\bob\rundll32.exe"


def test_identical_detections_within_a_minute_are_merged():
    hits = run(access_rule(), [lsass(DUMPER, 0), lsass(DUMPER, 0.5), lsass(DUMPER, 40)])
    assert len(hits) == 1
    assert len(hits[0].events) == 3
    assert hits[0].reasons[-1].startswith("3 matching events merged")


def test_merge_chains_but_not_across_a_gap():
    events = [lsass(DUMPER, 0), lsass(DUMPER, 50), lsass(DUMPER, 100), lsass(DUMPER, 300)]
    hits = run(access_rule(), events)
    assert [len(h.events) for h in hits] == [3, 1]  # each within 60s of the previous


@pytest.mark.parametrize(
    "other",
    [
        lsass(r"C:\Tools\procdump.exe", 1),  # different process
        lsass(DUMPER, 1, host="WS02"),  # different host
    ],
)
def test_different_process_or_host_is_not_merged(other):
    assert len(run(access_rule(), [lsass(DUMPER, 0), other])) == 2


def test_same_event_in_two_files_is_counted_once():
    first = make_event(4624, LogonType=9, record_id=77, TargetUserName="alice")
    copy = make_event(4624, LogonType=9, record_id=77, TargetUserName="alice")
    copy.source_file = "other_export.evtx"
    hits = run(rule({"match": {"event_id": "4624"}}), [first, copy])
    assert len(hits) == 1
    assert hits[0].events == [first]
    assert hits[0].also_seen_in == ["other_export.evtx"]


def test_suppressed_rule_dropped_only_for_shared_events():
    low = access_rule(rule_id="any-access", severity="low")
    high = access_rule(
        rule_id="dumper-access",
        match={"SourceImage|endswith": "rundll32.exe"},
        suppresses=["any-access"],
    )
    hits = run([low, high], [lsass(DUMPER, 0), lsass(r"C:\Tools\other.exe", 500)])
    assert sorted(h.rule.id for h in hits) == ["any-access", "dumper-access"]
    # the low detection that is left is the one the high rule did not cover
    low_hit = next(h for h in hits if h.rule.id == "any-access")
    assert low_hit.events[0].fields["SourceImage"].endswith("other.exe")


def test_details_template_is_rendered():
    r = access_rule(details="{SourceImage} (access {GrantedAccess})")
    hits = run(r, [lsass(DUMPER, 0)])
    assert hits[0].details == DUMPER + " (access 0x1fffff)"


def test_details_list_differing_values_of_merged_events():
    r = access_rule(details="{GrantedAccess}")
    hits = run(r, [lsass(DUMPER, 0, access="0x1010"), lsass(DUMPER, 1, access="0x1410")])
    assert hits[0].details == "0x1010; 0x1410"


def test_threshold_details_summary():
    hits = run(spray_rule(3), [fail("a", 0), fail("b", 1), fail("c", 2)])
    assert hits[0].details == "source_ip=10.0.0.66: 3 target_user (a, b, c)"


def test_details_literal_fallback_and_windows_empty_marker():
    r = parse_rule(
        {
            "id": "pth",
            "title": "t",
            "description": "d",
            "severity": "medium",
            "attack": ATTACK,
            "logic": {"match": {"event_id": "4624"}},
            "details": '{TargetUserName} as {TargetOutboundUserName|"(not logged)"}',
        }
    )
    old, new = (
        make_event(4624, TargetUserName="alice", TargetOutboundUserName="-"),
        make_event(4624, seconds=500, TargetUserName="bob", TargetOutboundUserName="evil"),
    )
    hits = run(r, [old, new])
    assert [h.details for h in hits] == ["alice as (not logged)", "bob as evil"]


def test_sequence_details_join_follow_ups():
    r = parse_rule(
        {
            "id": "seq",
            "title": "t",
            "description": "d",
            "severity": "high",
            "attack": ATTACK,
            "logic": {
                "type": "sequence",
                "first": {"match": {"event_id": "4720"}},
                "then": {"match": {"event_id": "4732"}},
                "join": {"TargetSid": "MemberSid"},
                "window": "1h",
            },
            "details": "{first.TargetUserName} -> {then.TargetUserName}",
        }
    )
    events = [created(SID, 0), added(SID, 10, "Administrators"), added(SID, 20, "Backup Operators")]
    hits = run(r, events)
    assert hits[0].details == "bob -> Administrators, Backup Operators"


# --------------------------------------------------------------------------- repeat grouping

HOUR = timedelta(hours=1)


def test_repeats_of_one_rule_on_one_host_become_one_row():
    r = access_rule(details="{SourceImage}")
    hits = run(r, [lsass(DUMPER, 0), lsass(DUMPER, 600), lsass(r"C:\Tools\pd.exe", 1500)])
    assert len(hits) == 3  # more than 60 s apart: not merged by the engine
    [row] = group_repeats(hits, HOUR)
    assert row.occurrences == 3
    assert len(row.events) == 3
    assert (row.last_seen - row.first_seen).total_seconds() == 1500
    assert row.details == DUMPER + "; " + r"C:\Tools\pd.exe"
    assert row.reasons[-1].startswith("3 separate hits of this rule on the same host")
    assert "within 1h of the previous" in row.reasons[-1]


def test_repeats_chain_but_not_across_a_gap_longer_than_the_window():
    hits = run(access_rule(), [lsass(DUMPER, 0), lsass(DUMPER, 3000), lsass(DUMPER, 9000)])
    rows = group_repeats(hits, HOUR)
    assert [r.occurrences for r in rows] == [2, 1]


def test_repeats_on_another_host_or_for_another_account_stay_separate():
    r = rule({"match": {"event_id": "4688"}})
    hits = run(
        r,
        [
            make_event(4688, seconds=0, computer="WS01", SubjectUserName="alice"),
            make_event(4688, seconds=600, computer="WS02", SubjectUserName="alice"),
            make_event(4688, seconds=1200, computer="WS01", SubjectUserName="bob"),
            make_event(4688, seconds=1800, computer="ws01.corp.local", SubjectUserName="ALICE"),
        ],
    )
    rows = group_repeats(hits, HOUR)
    assert sorted((r.hosts[0].split(".")[0].lower(), r.occurrences) for r in rows) == [
        ("ws01", 1),
        ("ws01", 2),
        ("ws02", 1),
    ]


def test_threshold_repeats_group_by_the_threshold_key():
    burst = [fail(u, s) for u, s in (("a", 0), ("b", 1), ("c", 2))]
    later = [fail(u, s) for u, s in (("d", 900), ("e", 901), ("f", 902))]
    other_ip = [fail(u, 1000 + i, ip="10.0.0.99") for i, u in enumerate("ghi")]
    rows = group_repeats(run(spray_rule(3), burst + later + other_ip), HOUR)
    by_ip = {r.group["source_ip"]: r.occurrences for r in rows}
    assert by_ip == {"10.0.0.66": 2, "10.0.0.99": 1}


def test_a_single_hit_is_left_as_it_is():
    [hit] = run(access_rule(), [lsass(DUMPER, 0)])
    [row] = group_repeats([hit], HOUR)
    assert row is hit
    assert row.occurrences == 1
    assert not any("separate hits" in reason for reason in row.reasons)
