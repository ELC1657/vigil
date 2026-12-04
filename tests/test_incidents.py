"""Incident grouping: which detections become one story, and how severe it is."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from tests.conftest import make_event
from vigil.engine import Engine
from vigil.incidents import build_incidents, entities
from vigil.incidents import story as story_text
from vigil.models import Detection, Event, Severity
from vigil.rules import BUILTIN_DIR, Rule, load_rules, parse_rule

MINUTE = 60
HOUR = 3600


def make_rule(rule_id: str, severity: str = "medium", *tactics: str) -> Rule:
    tactics = tactics or ("execution",)
    return parse_rule(
        {
            "id": rule_id,
            "title": rule_id,
            "description": "d",
            "severity": severity,
            "attack": [{"technique": "T1000", "name": "Test", "tactic": list(tactics)}],
            "logic": {"type": "single", "match": {"event_id": "1"}},
        }
    )


def detection(rule: Rule, seconds: float, **fields: Any) -> Detection:
    fields.setdefault("computer", "WS01.corp.local")
    return Detection(rule=rule, events=[make_event(4688, seconds=seconds, **fields)])


def story(*detections: Detection) -> list[list[str]]:
    """Rule IDs per incident, so assertions read like the grouping they expect."""
    return [[d.rule.id for d in i.detections] for i in build_incidents(list(detections))]


# --------------------------------------------------------------------------- end to end


def test_spray_new_admin_and_log_clear_on_one_dc_is_one_raised_incident():
    """The specification's example, run through the real built-in rules and engine."""
    rules, errors = load_rules([BUILTIN_DIR])
    assert not errors
    dc = "DC01.corp.local"
    events: list[Event] = [
        make_event(4625, seconds=i, computer=dc, TargetUserName=f"user{i}", IpAddress="10.9.9.9")
        for i in range(12)
    ]
    events += [
        make_event(
            4720,
            seconds=10 * MINUTE,
            computer=dc,
            SubjectUserName="mallory",
            SubjectLogonId="0x5a5a5",
            TargetUserName="backdoor",
            TargetSid="S-1-5-21-1-2-3-1337",
        ),
        make_event(
            4732,
            seconds=11 * MINUTE,
            computer=dc,
            SubjectUserName="mallory",
            SubjectLogonId="0x5a5a5",
            MemberSid="S-1-5-21-1-2-3-1337",
            MemberName="-",
            TargetUserName="Administrators",
            TargetSid="S-1-5-32-544",
        ),
        make_event(
            1102,
            channel="Security",
            seconds=15 * MINUTE,
            computer=dc,
            provider="Microsoft-Windows-Eventlog",
            SubjectUserName="mallory",
            SubjectLogonId="0x5a5a5",
        ),
    ]
    engine = Engine(rules)
    for event in events:
        engine.feed(event)
    detections = engine.finish()
    incidents = build_incidents(detections)
    assert len(incidents) == 1
    incident = incidents[0]
    assert [d.rule.id for d in incident.detections] == [
        "password-spraying",
        "account-created-added-to-privileged-group",
        "privileged-group-member-added",
        "event-log-cleared",
    ]
    assert incident.tactics == ["credential-access", "persistence", "defense-evasion"]
    # highest detection is high; three tactics raise it to critical
    assert incident.severity == Severity.CRITICAL
    assert incident.severity_reason.startswith("high (highest detection), raised to critical")
    assert any(link.startswith("host DC01") for link in incident.links)


def test_a_low_log_clear_after_a_high_detection_lands_in_a_high_incident():
    clear = make_rule("log-cleared", "low", "defense-evasion")
    lsass = make_rule("lsass", "high", "credential-access")
    incidents = build_incidents([detection(lsass, 0), detection(clear, 5 * MINUTE)])
    assert len(incidents) == 1
    assert incidents[0].severity == Severity.HIGH


def test_a_log_clear_on_its_own_is_not_an_incident():
    clear = make_rule("log-cleared", "low", "defense-evasion")
    assert build_incidents([detection(clear, 0)]) == []


# --------------------------------------------------------------------------- two rules minimum


def test_one_rule_repeating_on_one_host_is_not_an_incident():
    lsass = make_rule("lsass", "high", "credential-access")
    repeats = [detection(lsass, i * 10 * MINUTE) for i in range(4)]
    assert build_incidents(repeats) == []


def test_repeats_join_an_incident_once_a_second_rule_is_linked():
    lsass = make_rule("lsass", "high", "credential-access")
    clear = make_rule("log-cleared", "low", "defense-evasion")
    assert story(
        detection(lsass, 0), detection(lsass, 5 * MINUTE), detection(clear, 9 * MINUTE)
    ) == [["lsass", "lsass", "log-cleared"]]


# --------------------------------------------------------------------------- linking


def test_same_host_within_the_window_links():
    a, b = make_rule("a"), make_rule("b")
    assert story(detection(a, 0), detection(b, 59 * MINUTE)) == [["a", "b"]]


def test_same_host_outside_the_window_does_not_link():
    a, b = make_rule("a"), make_rule("b")
    assert story(detection(a, 0), detection(b, 61 * MINUTE)) == []


def test_window_counts_from_the_end_of_the_earlier_detection():
    a, b = make_rule("a"), make_rule("b")
    long_one = Detection(
        rule=a,
        events=[
            make_event(4688, seconds=0, computer="WS01"),
            make_event(4688, seconds=2 * HOUR, computer="WS01"),
        ],
    )
    assert story(long_one, detection(b, 2 * HOUR + 30 * MINUTE)) == [["a", "b"]]


def test_window_is_configurable():
    a, b = make_rule("a"), make_rule("b")
    detections = [detection(a, 0), detection(b, 90 * MINUTE)]
    assert build_incidents(detections) == []
    assert len(build_incidents(detections, window=timedelta(hours=2))) == 1


def test_links_are_transitive_across_hosts_through_an_account():
    a, b, c = make_rule("a"), make_rule("b"), make_rule("c")
    on_ws = detection(a, 0, computer="WS01")
    alice_on_ws = detection(b, MINUTE, computer="WS01", SubjectUserName="alice")
    alice_on_dc = detection(c, 2 * MINUTE, computer="DC01", SubjectUserName="alice")
    assert story(on_ws, alice_on_ws, alice_on_dc) == [["a", "b", "c"]]


def test_hosts_match_on_their_short_name():
    a, b = make_rule("a"), make_rule("b")
    assert story(
        detection(a, 0, computer="DC01.corp.local"), detection(b, MINUTE, computer="dc01")
    ) == [["a", "b"]]


def test_source_ip_links_detections_on_different_hosts():
    a, b = make_rule("a"), make_rule("b")
    assert story(
        detection(a, 0, computer="WS01", IpAddress="10.1.1.1"),
        detection(b, MINUTE, computer="DC01", IpAddress="10.1.1.1"),
    ) == [["a", "b"]]


def test_different_hosts_with_nothing_in_common_stay_apart():
    a, b = make_rule("a"), make_rule("b")
    assert story(detection(a, 0, computer="WS01"), detection(b, MINUTE, computer="DC01")) == []


def test_logon_session_links_with_the_longer_window():
    a, b = make_rule("a"), make_rule("b")
    first = detection(a, 0, SubjectUserName="SYSTEM", SubjectLogonId="0xabc123")
    later = detection(b, 5 * HOUR, SubjectUserName="SYSTEM", SubjectLogonId="0xABC123")
    [incident] = build_incidents([first, later])
    assert incident.links == ["logon session 0xabc123 on WS01 (1 link)"]


def test_logon_session_must_be_on_the_same_host():
    a, b = make_rule("a"), make_rule("b")
    first = detection(a, 0, computer="WS01", SubjectLogonId="0xabc123")
    later = detection(b, 5 * HOUR, computer="WS02", SubjectLogonId="0xabc123")
    assert build_incidents([first, later]) == []


# ------------------------------------------------------------------ noise that must not link


def test_noisy_accounts_do_not_link_across_hosts():
    a, b = make_rule("a"), make_rule("b")
    for name in ("SYSTEM", "NETWORK SERVICE", "WS01$", "DWM-1", "-"):
        first = detection(a, 0, computer="WS01", SubjectUserName=name)
        second = detection(b, MINUTE, computer="DC01", SubjectUserName=name)
        assert build_incidents([first, second]) == [], name


def test_system_logon_sessions_do_not_link():
    a, b = make_rule("a"), make_rule("b")
    first = detection(a, 0, SubjectLogonId="0x3e7")
    later = detection(b, 5 * HOUR, SubjectLogonId="0x3e7")
    assert build_incidents([first, later]) == []


def test_loopback_addresses_do_not_link():
    a, b = make_rule("a"), make_rule("b")
    first = detection(a, 0, computer="WS01", IpAddress="127.0.0.1")
    second = detection(b, MINUTE, computer="DC01", IpAddress="127.0.0.1")
    assert build_incidents([first, second]) == []


def test_a_detection_naming_many_accounts_does_not_link_by_account():
    spray = make_rule("spray")
    other = make_rule("other")
    many = Detection(
        rule=spray,
        events=[
            make_event(4625, seconds=i, computer="DC01", TargetUserName=f"user{i}")
            for i in range(11)
        ],
    )
    assert not any(e.kind == "account" for e in entities(many))
    assert build_incidents([many, detection(other, MINUTE, SubjectUserName="user3")]) == []


# --------------------------------------------------------------------------- severity


def test_three_tactics_raise_severity_one_level():
    a = make_rule("a", "medium", "execution")
    b = make_rule("b", "low", "persistence")
    c = make_rule("c", "low", "defense-evasion")
    [incident] = build_incidents([detection(a, 0), detection(b, 60), detection(c, 120)])
    assert incident.tactics == ["execution", "persistence", "defense-evasion"]
    assert incident.severity == Severity.HIGH
    assert "raised to high" in incident.severity_reason


def test_two_tactics_do_not_raise():
    a = make_rule("a", "medium", "execution")
    b = make_rule("b", "low", "persistence")
    [incident] = build_incidents([detection(a, 0), detection(b, 60)])
    assert incident.severity == Severity.MEDIUM


def test_one_detection_with_many_tactics_is_not_raised():
    """Only each rule's primary tactic counts: one action is not a multi-stage attack."""
    rule = make_rule("a", "medium", "privilege-escalation", "persistence", "defense-evasion")
    other = make_rule("b", "medium", "privilege-escalation")
    [incident] = build_incidents([detection(rule, 0), detection(other, MINUTE)])
    assert incident.tactics == ["privilege-escalation"]
    assert incident.severity == Severity.MEDIUM


def test_repeats_of_one_tactic_do_not_raise():
    a = make_rule("a", "medium", "execution")
    b = make_rule("b", "medium", "execution")
    c = make_rule("c", "medium", "execution")
    [incident] = build_incidents([detection(a, 0), detection(b, 60), detection(c, 120)])
    assert incident.severity == Severity.MEDIUM


def test_critical_is_the_ceiling():
    a = make_rule("a", "critical", "credential-access")
    b = make_rule("b", "low", "persistence")
    c = make_rule("c", "low", "defense-evasion")
    [incident] = build_incidents([detection(a, 0), detection(b, 60), detection(c, 120)])
    assert incident.severity == Severity.CRITICAL
    assert "already critical" in incident.severity_reason


# --------------------------------------------------------------------------- output shape


def test_ids_follow_time_order_and_are_deterministic():
    a, b, c, x = make_rule("a"), make_rule("b"), make_rule("c"), make_rule("x")
    detections = [
        detection(c, 3 * HOUR, computer="WS03"),
        detection(x, 3 * HOUR + 60, computer="WS03"),
        detection(a, 0, computer="WS01"),
        detection(x, 60, computer="WS01"),
        detection(b, HOUR * 1.5, computer="WS02"),
        detection(x, HOUR * 1.5 + 60, computer="WS02"),
    ]
    first = build_incidents(detections)
    again = build_incidents(list(reversed(detections)))
    # the base time in conftest is 2024-03-10 09:00:00 UTC
    assert [i.id for i in first] == [
        "INC-20240310-090000",
        "INC-20240310-103000",
        "INC-20240310-120000",
    ]
    assert [i.id for i in again] == [i.id for i in first]
    assert [i.detections[0].rule.id for i in first] == ["a", "b", "c"]


def test_ids_do_not_change_when_another_incident_disappears():
    a, c, x = make_rule("a"), make_rule("c"), make_rule("x")
    early = [detection(a, 0, computer="WS01"), detection(x, 60, computer="WS01")]
    late = [detection(c, 3 * HOUR, computer="WS03"), detection(x, 3 * HOUR + 60, computer="WS03")]
    both = {i.detections[0].rule.id: i.id for i in build_incidents(early + late)}
    alone = {i.detections[0].rule.id: i.id for i in build_incidents(late)}
    assert alone["c"] == both["c"] == "INC-20240310-120000"


def test_incidents_starting_in_the_same_second_get_a_suffix():
    a, b = make_rule("a"), make_rule("b")
    incidents = build_incidents(
        [
            detection(a, 0, computer="WS01"),
            detection(b, 60, computer="WS01"),
            detection(a, 0, computer="WS02"),
            detection(b, 60, computer="WS02"),
        ]
    )
    assert [i.id for i in incidents] == ["INC-20240310-090000", "INC-20240310-090000-2"]


# --------------------------------------------------------------------------- log clears and order


def clear_rule() -> Rule:
    return parse_rule(
        {
            "id": "log-cleared",
            "title": "log cleared",
            "description": "d",
            "severity": "low",
            "covers_tracks": "true",
            "attack": [{"technique": "T1070.001", "name": "Clear", "tactic": "defense-evasion"}],
            "logic": {"type": "single", "match": {"event_id": "1102"}},
        }
    )


EXECUTION = make_rule("execution-rule", "medium", "execution")
PERSISTENCE = make_rule("persistence-rule", "medium", "persistence")


def test_a_log_clear_after_the_activity_covers_tracks_and_raises():
    [incident] = build_incidents(
        [
            detection(EXECUTION, 0),
            detection(PERSISTENCE, 5 * MINUTE),
            detection(clear_rule(), 10 * MINUTE),
        ]
    )
    assert incident.preceding == []
    assert incident.tactics == ["execution", "persistence", "defense-evasion"]
    assert incident.severity == Severity.HIGH  # medium, raised for 3 tactics
    assert "log-cleared after the activity (covering tracks)" in incident.severity_reason
    assert story_text(incident) == "execution-rule -> persistence-rule -> log-cleared"


def test_a_log_clear_before_the_activity_is_preceding_and_does_not_raise():
    clear = detection(clear_rule(), 0)
    [incident] = build_incidents(
        [clear, detection(EXECUTION, 5 * MINUTE), detection(PERSISTENCE, 10 * MINUTE)]
    )
    assert incident.preceding == [clear]
    assert incident.precedes(clear)
    assert incident.detections[0] is clear  # still linked, still in the timeline
    assert incident.tactics == ["execution", "persistence"]
    assert incident.severity == Severity.MEDIUM
    assert "log-cleared before the activity (preceding activity" in incident.severity_reason
    assert story_text(incident) == (
        "log-cleared (preceding activity) -> execution-rule -> persistence-rule"
    )


def test_a_log_clear_between_detections_counts_as_covering_tracks():
    clear = detection(clear_rule(), 5 * MINUTE)
    [incident] = build_incidents(
        [detection(EXECUTION, 0), clear, detection(PERSISTENCE, 10 * MINUTE)]
    )
    assert incident.preceding == []
    assert incident.severity == Severity.HIGH


def test_clears_before_and_after_the_activity_are_judged_separately():
    before, after = detection(clear_rule(), 0), detection(clear_rule(), 30 * MINUTE)
    [incident] = build_incidents(
        [before, detection(EXECUTION, 5 * MINUTE), detection(PERSISTENCE, 10 * MINUTE), after]
    )
    assert incident.preceding == [before]
    assert incident.tactics == ["execution", "persistence", "defense-evasion"]
    assert story_text(incident) == (
        "log-cleared (preceding activity) -> execution-rule -> persistence-rule -> log-cleared"
    )


def test_story_collapses_repeats():
    a, b = make_rule("a"), make_rule("b")
    [incident] = build_incidents([detection(a, 0), detection(a, 60), detection(b, 120)])
    assert story_text(incident) == "a (x2) -> b"


def test_a_detection_is_in_at_most_one_incident():
    rules = [make_rule(f"r{i}") for i in range(6)]
    detections = [
        detection(rule, i * 20 * MINUTE, computer=f"WS0{i % 2}") for i, rule in enumerate(rules)
    ]
    lonely = detection(make_rule("lonely"), 0, computer="SRV9")
    incidents = build_incidents([*detections, lonely])
    grouped = [d for i in incidents for d in i.detections]
    assert sorted(map(id, grouped)) == sorted(map(id, detections))
    assert len(grouped) == len(set(map(id, grouped)))


def test_incident_summary_properties():
    a, b = make_rule("a"), make_rule("b")
    first = detection(a, 0, SubjectUserName="alice")
    second = Detection(
        rule=b,
        events=[
            make_event(4688, seconds=60, computer="WS01.corp.local", SubjectUserName="ALICE"),
            make_event(4688, seconds=90, computer="WS01.corp.local", SubjectUserName="bob"),
        ],
    )
    [incident] = build_incidents([second, first])
    assert incident.hosts == ["WS01.corp.local"]
    assert incident.users == ["alice", "bob"]
    assert incident.event_count == 3
    assert (incident.last_seen - incident.first_seen).total_seconds() == 90
    assert [t.id for t in incident.techniques] == ["T1000"]


def test_no_detections_no_incidents():
    assert build_incidents([]) == []
