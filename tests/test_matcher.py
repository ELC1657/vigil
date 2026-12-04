from __future__ import annotations

import pytest

from tests.conftest import make_event
from vigil.rules import RuleError, parse_rule


def selector(match: dict, exclude: list | None = None):
    """Build a Selector through the real loader, so tests also cover YAML-shaped input."""
    logic: dict = {"type": "single", "match": match}
    if exclude:
        logic["exclude"] = exclude
    rule = parse_rule(
        {
            "id": "t",
            "title": "t",
            "description": "t",
            "severity": "low",
            "attack": [{"technique": "T1000", "name": "x", "tactic": "execution"}],
            "logic": logic,
        }
    )
    return rule.logic.selector


SYSMON = "Microsoft-Windows-Sysmon/Operational"


def proc(**fields):
    defaults = {
        "Image": r"C:\Windows\System32\cmd.exe",
        "ParentImage": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
        "CommandLine": "cmd.exe /c whoami",
        "User": r"CORP\alice",
    }
    return make_event(1, SYSMON, **{**defaults, **fields})


@pytest.mark.parametrize(
    ("match", "hits"),
    [
        ({"event_id": "1"}, True),
        ({"event_id": ["4688", "1"]}, True),
        ({"event_id": "4688"}, False),
        ({"CommandLine": "CMD.EXE /C WHOAMI"}, True),  # equals is case-insensitive
        ({"CommandLine": "cmd.exe"}, False),  # equals is the whole value
        ({"CommandLine|contains": "WhoAmI"}, True),
        ({"CommandLine|contains": ["mimikatz", "whoami"]}, True),  # list = any of
        ({"process|endswith": r"\cmd.exe"}, True),
        ({"process|endswith": r"\powershell.exe"}, False),
        ({"parent_process|startswith": r"c:\program files\microsoft office"}, True),
        ({"CommandLine|re": r"/c\s+who"}, True),
        ({"CommandLine|re": r"^powershell"}, False),
        ({"subject_user": "alice", "subject_domain": "corp"}, True),  # AND of conditions
        ({"subject_user": "alice", "subject_domain": "other"}, False),
        ({"NoSuchField": "x"}, False),  # a missing field never matches
        ({"NoSuchField|exists": "false"}, True),
        ({"CommandLine|exists": "true"}, True),
        ({"CommandLine|exists": "false"}, False),
    ],
)
def test_operators(match, hits):
    assert (selector(match).test(proc()) is not None) is hits


def test_exclude_blocks_act_as_not():
    sel = selector(
        {"event_id": "1", "process|endswith": r"\cmd.exe"},
        exclude=[{"subject_user": "svc_backup"}, {"CommandLine|contains": "whoami"}],
    )
    assert sel.test(proc()) is None  # second exclude block matches
    assert sel.test(proc(CommandLine="cmd.exe /c dir")) is not None


def test_exclude_block_needs_all_its_conditions():
    sel = selector({"event_id": "1"}, exclude=[{"subject_user": "alice", "CommandLine": "nope"}])
    assert sel.test(proc()) is not None


def test_reasons_show_the_matched_values():
    reasons = selector({"event_id": "1", "CommandLine|contains": ["whoami", "net user"]}).test(
        proc()
    )
    assert reasons == ["event_id = 1", "CommandLine contains [whoami, net user]: cmd.exe /c whoami"]


def test_reasons_keep_the_authors_case():
    reasons = selector({"channel": SYSMON}).test(proc())
    assert reasons == [f"channel = {SYSMON}"]


def test_hex_value_is_not_turned_into_a_number():
    # A plain YAML loader would read 0x17 as 23 and the rule would never match.
    import yaml

    data = yaml.load("TicketEncryptionType: 0x17", Loader=yaml.BaseLoader)
    sel = selector({"event_id": "4769", **data})
    event = make_event(4769, TicketEncryptionType="0x17")
    assert sel.test(event) is not None


def test_bad_regex_is_a_rule_error():
    with pytest.raises(RuleError, match="invalid regex"):
        selector({"CommandLine|re": "("})


def test_match_list_is_any_of_its_blocks():
    from vigil.rules import parse_rule

    rule = parse_rule(
        {
            "id": "t",
            "title": "t",
            "description": "t",
            "severity": "low",
            "attack": [{"technique": "T1000", "name": "x", "tactic": "execution"}],
            "logic": {
                "match": [
                    {"event_id": "7045", "ImagePath|contains": "cmd"},
                    {"event_id": "4697", "ServiceFileName|contains": "cmd"},
                ]
            },
        }
    )
    sel = rule.logic.selector
    assert sel.event_ids() == frozenset({7045, 4697})
    assert sel.test(make_event(7045, "System", ImagePath="cmd.exe /c x")) is not None
    assert sel.test(make_event(4697, ServiceFileName="cmd.exe /c x")) is not None
    # the field of the other shape does not count: 7045 has no ServiceFileName
    assert sel.test(make_event(7045, "System", ServiceFileName="cmd.exe")) is None
    assert (
        sel.describe() == "(event_id = 7045; ImagePath contains cmd) OR "
        "(event_id = 4697; ServiceFileName contains cmd)"
    )


def test_match_list_must_not_be_empty():
    with pytest.raises(RuleError, match="must not be an empty list"):
        selector([])
