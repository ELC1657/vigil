"""The search / filter query language."""

from __future__ import annotations

import pytest

from tests.conftest import make_event
from vigil.models import Detection
from vigil.rules import parse_rule
from vigil.search import parse_detection_filter, parse_query

FAILED = make_event(
    4625,
    computer="DC01.corp.local",
    TargetUserName="Administrator",
    IpAddress="10.0.0.66",
    LogonType=3,
)
PROCESS = make_event(
    1,
    channel="Microsoft-Windows-Sysmon/Operational",
    computer="WS01",
    Image=r"C:\Windows\System32\cmd.exe",
    CommandLine="cmd.exe /c whoami",
    User="CORP\\bob",
)


def hits(text: str) -> list[int]:
    query = parse_query(text)
    assert not query.errors, query.errors
    return [e.event_id for e in (FAILED, PROCESS) if query.matches(e)]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", [4625, 1]),
        ("event_id:4625", [4625]),
        ("id:4624,4625", [4625]),
        ("id:462", []),  # numbers are exact, not substrings
        ("user:admin", [4625]),
        ("user:BOB", [1]),
        ("host:dc01", [4625]),
        ("-host:dc01", [1]),
        ("ip:10.0.0", [4625]),
        ('cmd:"/c whoami"', [1]),
        ("whoami", [1]),
        ("-whoami", [4625]),
        ("TargetUserName:administrator", [4625]),
        ("targetusername:administrator", [4625]),  # raw field names ignore case
        ("logon_type:3 user:admin", [4625]),
        ("logon_type:3 user:bob", []),
        ("NoSuchField:x", []),
        ("channel:sysmon", [1]),
    ],
)
def test_event_queries(text: str, expected: list[int]):
    assert hits(text) == expected


def test_bad_number_is_reported_not_raised():
    query = parse_query("event_id:abc user:x")
    assert query.errors == ("event_id:abc: event_id must be a number",)
    assert [t.key for t in query.terms] == ["user"]


def test_unclosed_quote_still_searches():
    assert hits('cmd:"whoami') == [1]


def test_empty_value_is_an_error():
    assert parse_query("user:").errors


# --------------------------------------------------------------------------- detections


def _detection(rule_id: str, severity: str, technique: str, tactic: str, event) -> Detection:
    rule = parse_rule(
        {
            "id": rule_id,
            "title": rule_id.replace("-", " "),
            "description": "d",
            "severity": severity,
            "attack": [{"technique": technique, "name": "Name", "tactic": tactic}],
            "logic": {"match": {"event_id": "1"}},
        }
    )
    return Detection(rule=rule, events=[event], details="evidence here")


SPRAY = _detection("password-spraying", "high", "T1110.003", "credential-access", FAILED)
SHELL = _detection("office-shell", "medium", "T1204.002", "execution", PROCESS)


def filtered(text: str) -> list[str]:
    query = parse_detection_filter(text)
    assert not query.errors, query.errors
    return [d.rule.id for d in (SPRAY, SHELL) if query.matches_detection(d)]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", ["password-spraying", "office-shell"]),
        ("sev:high", ["password-spraying"]),
        ("sev:medium", ["password-spraying", "office-shell"]),  # that severity or above
        ("severity:critical", []),
        ("rule:spray", ["password-spraying"]),
        ("tech:T1110", ["password-spraying"]),
        ("t:t1204", ["office-shell"]),
        ("tactic:execution", ["office-shell"]),
        ("host:ws01", ["office-shell"]),
        ("user:admin", ["password-spraying"]),
        ("-host:ws01", ["password-spraying"]),
        ("evidence", ["password-spraying", "office-shell"]),
        ("credential", ["password-spraying"]),
    ],
)
def test_detection_filters(text: str, expected: list[str]):
    assert filtered(text) == expected


def test_detection_filter_errors():
    assert parse_detection_filter("sev:urgent").errors
    assert parse_detection_filter("colour:red").errors
