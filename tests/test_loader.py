from __future__ import annotations

import copy
from datetime import timedelta
from pathlib import Path

import pytest

from vigil.models import Severity
from vigil.rules import (
    BUILTIN_DIR,
    RuleError,
    ThresholdLogic,
    load_rule_file,
    load_rules,
    parse_rule,
)

VALID = {
    "id": "example-rule",
    "title": "Example",
    "description": "Something\n  worth   noticing.",
    "severity": "high",
    "attack": [
        {
            "technique": "T1550.002",
            "name": "Pass the Hash",
            "tactic": ["defense-evasion", "lateral-movement"],
        }
    ],
    "logic": {"type": "single", "match": {"event_id": "4624", "logon_type": "9"}},
    "false_positives": ["runas /netonly"],
}

THRESHOLD = {
    **VALID,
    "logic": {
        "type": "threshold",
        "match": {"event_id": ["4625", "4771"]},
        "group_by": "source_ip",
        "distinct": "target_user",
        "threshold": "5",
        "window": "5m",
    },
}


def with_changes(base: dict, **changes) -> dict:
    data = copy.deepcopy(base)
    for dotted, value in changes.items():
        target = data
        *parents, last = dotted.split("__")
        for key in parents:
            target = target[key]
        if value is DELETE:
            del target[last]
        else:
            target[last] = value
    return data


DELETE = object()


def test_valid_single_rule():
    rule = parse_rule(VALID)
    assert rule.id == "example-rule"
    assert rule.severity is Severity.HIGH
    assert rule.kind == "single"
    assert rule.description == "Something worth noticing."  # whitespace folded
    assert rule.techniques[0].tactics == ("defense-evasion", "lateral-movement")
    assert rule.tactics == ("defense-evasion", "lateral-movement")
    assert rule.techniques[0].url == "https://attack.mitre.org/techniques/T1550/002/"
    assert rule.false_positives == ("runas /netonly",)


def test_valid_threshold_rule():
    rule = parse_rule(THRESHOLD)
    assert isinstance(rule.logic, ThresholdLogic)
    assert rule.logic.group_by == ("source_ip",)
    assert rule.logic.distinct == "target_user"
    assert rule.logic.threshold == 5
    assert rule.logic.window == timedelta(minutes=5)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"title": DELETE}, "missing required key 'title'"),
        ({"treshold": "5"}, "unknown key"),
        ({"id": "Bad ID"}, "lowercase letters"),
        ({"severity": "urgent"}, "unknown severity"),
        ({"attack": []}, "at least one technique"),
        (
            {"attack": [{"technique": "1110", "name": "x", "tactic": "credential-access"}]},
            "ATT&CK ID",
        ),
        (
            {"attack": [{"technique": "T1110", "name": "x", "tactic": "hacking"}]},
            "not an ATT&CK tactic",
        ),
        ({"logic__type": "chain"}, "must be one of: single, threshold, sequence"),
        ({"logic__match": {}}, "at least one condition"),
        ({"logic__match": {"CommandLine|has": "x"}}, "unknown modifier"),
        ({"logic__match": {"bad field": "x"}}, "not a valid field name"),
        ({"logic__match": {"event_id": "abc"}}, "must be numbers"),
        ({"logic__match": {"CommandLine|exists": "maybe"}}, "true or false"),
        ({"logic__group_by": "source_ip"}, "unknown key"),  # threshold keys on a single rule
    ],
)
def test_invalid_rules(changes, message):
    with pytest.raises(RuleError, match=message):
        parse_rule(with_changes(VALID, **changes))


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"logic__window": DELETE}, "logic.window is required"),
        ({"logic__window": "5 minutes"}, "30s, 5m"),
        ({"logic__window": "0m"}, "30s, 5m"),
        ({"logic__threshold": "1"}, "at least 2"),
        ({"logic__threshold": "five"}, "at least 2"),
    ],
)
def test_invalid_threshold_rules(changes, message):
    with pytest.raises(RuleError, match=message):
        parse_rule(with_changes(THRESHOLD, **changes))


def test_load_reports_file_and_continues(tmp_path: Path):
    (tmp_path / "good.yml").write_text(
        "id: good\ntitle: g\ndescription: d\nseverity: low\n"
        "attack: [{technique: T1000, name: n, tactic: execution}]\n"
        "logic: {match: {event_id: 1}}\n"
    )
    (tmp_path / "typo.yaml").write_text("id: typo\ntitle: [unclosed\n")
    (tmp_path / "notes.txt").write_text("ignored")
    rules, errors = load_rules([tmp_path])
    assert [r.id for r in rules] == ["good"]
    assert len(errors) == 1 and "typo.yaml" in str(errors[0])


def test_duplicate_ids_are_rejected(tmp_path: Path):
    text = (
        "id: same\ntitle: t\ndescription: d\nseverity: low\n"
        "attack: [{technique: T1000, name: n, tactic: execution}]\n"
        "logic: {match: {event_id: 1}}\n"
    )
    (tmp_path / "a.yml").write_text(text)
    (tmp_path / "b.yml").write_text(text)
    rules, errors = load_rules([tmp_path])
    assert len(rules) == 1
    assert "duplicate rule id" in str(errors[0])


def test_missing_rule_path_is_an_error(tmp_path: Path):
    _, errors = load_rules([tmp_path / "nope"])
    assert "no such rule file" in str(errors[0])


def test_every_builtin_rule_is_valid():
    rules, errors = load_rules([BUILTIN_DIR])
    assert errors == []
    assert len(rules) >= 5
    for rule in rules:
        assert rule.false_positives, f"{rule.id} has no false-positive notes"
        assert rule.references, f"{rule.id} has no references"
        assert rule.path is not None and rule.path.stem == rule.id, "file name should match id"


def test_load_rule_file_error_names_the_file(tmp_path: Path):
    path = tmp_path / "x.yml"
    path.write_text("id: x\n")
    with pytest.raises(RuleError, match=r"x\.yml: missing required key"):
        load_rule_file(path)


SEQUENCE = {
    **VALID,
    "logic": {
        "type": "sequence",
        "first": {"match": {"event_id": "4720"}},
        "then": {"match": {"event_id": ["4728", "4732"]}, "exclude": [{"MemberSid": "S-1-5-18"}]},
        "join": {"TargetSid": "MemberSid"},
        "window": "1h",
    },
}


def test_valid_sequence_rule():
    from vigil.rules import SequenceLogic

    rule = parse_rule(SEQUENCE)
    assert rule.kind == "sequence"
    assert isinstance(rule.logic, SequenceLogic)
    assert rule.logic.join == (("TargetSid", "MemberSid"),)
    assert rule.logic.window == timedelta(hours=1)
    assert len(rule.logic.then.exclude) == 1


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"logic__join": DELETE}, "logic.join is required for sequence rules"),
        ({"logic__join": {}}, "at least one"),
        ({"logic__then": {"event_id": "4728"}}, "unknown key"),  # forgot the match: level
        ({"logic__first": {"exclude": [{"x": "y"}]}}, "logic.first.match is required"),
        ({"logic__match": {"event_id": "1"}}, "unknown key"),  # single-rule key on a sequence
    ],
)
def test_invalid_sequence_rules(changes, message):
    with pytest.raises(RuleError, match=message):
        parse_rule(with_changes(SEQUENCE, **changes))


def test_details_and_suppresses_are_parsed():
    rule = parse_rule(
        {
            **VALID,
            "details": "{target_user|TargetUserName} via {logon_process}",
            "suppresses": "other",
        }
    )
    assert rule.details == "{target_user|TargetUserName} via {logon_process}"
    assert rule.suppresses == ("other",)


@pytest.mark.parametrize(
    ("details", "message"),
    [
        ("{bad field}", "bad placeholder"),
        ("{then.TargetSid}", "only work in sequence rules"),
        ("{TargetSid", "unbalanced"),
    ],
)
def test_invalid_details(details, message):
    with pytest.raises(RuleError, match=message):
        parse_rule({**VALID, "details": details})


def test_sequence_details_may_use_first_and_then():
    rule = parse_rule({**SEQUENCE, "details": "{first.TargetUserName} -> {then.TargetUserName}"})
    assert rule.details is not None


def test_rule_cannot_suppress_itself():
    with pytest.raises(RuleError, match="cannot suppress itself"):
        parse_rule({**VALID, "suppresses": ["example-rule"]})


def test_suppressing_an_unknown_rule_is_an_error(tmp_path: Path):
    (tmp_path / "a.yml").write_text(
        "id: a\ntitle: t\ndescription: d\nseverity: low\n"
        "attack: [{technique: T1000, name: n, tactic: execution}]\n"
        "logic: {match: {event_id: 1}}\nsuppresses: [no-such-rule]\n"
    )
    rules, errors = load_rules([tmp_path])
    assert len(rules) == 1
    assert "suppresses unknown rule 'no-such-rule'" in str(errors[0])
