"""The Sigma loader: logsources, values, modifiers, conditions, skipping and the CLI."""

from __future__ import annotations

import json
import textwrap
import time
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from tests.conftest import FakeParser, as_item, make_event, make_record
from vigil.cli import app
from vigil.engine import Engine
from vigil.models import Event, Severity
from vigil.parsing import reader as reader_mod
from vigil.rules import Rule
from vigil.rules.sigma import (
    DEFAULT_STATUSES,
    SigmaUnsupported,
    load_sigma,
    parse_sigma,
    parse_statuses,
)

ROOT = Path(__file__).parent.parent
SIGMA_RULES = ROOT / "samples" / "sigma" / "rules" / "windows"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
runner = CliRunner()


def rule(detection: dict[str, Any], logsource: dict[str, str] | None = None, **extra: Any) -> Rule:
    doc = {
        "title": "Test rule",
        "id": "00000000-0000-0000-0000-000000000001",
        "logsource": logsource or {"product": "windows", "service": "security"},
        "detection": detection,
        "level": "high",
        **extra,
    }
    return parse_sigma(doc)


def hits(r: Rule, event: Event) -> bool:
    return r.logic.selectors[0].test(event) is not None


def sec(**fields: Any) -> Event:
    return make_event(4688, **fields)


def one(field: str, value: Any) -> Rule:
    return rule({"selection": {field: value}, "condition": "selection"})


# --------------------------------------------------------------------------- values and modifiers


@pytest.mark.parametrize(
    ("field", "value", "logged", "expected"),
    [
        # plain values: case-insensitive equality, lists are "any of"
        ("Name", "Value", "VALUE", True),
        ("Name", "Value", "Value2", False),
        ("Name", ["a", "b"], "B", True),
        ("Name", 3, "3", True),
        ("Name", True, "true", True),
        # wildcards, and backslash escaping as Sigma defines it
        ("Name", "a*c", "abbbc", True),
        ("Name", "a?c", "abc", True),
        ("Name", "a?c", "abbc", False),
        ("Name", r"a\*c", "a*c", True),
        ("Name", r"a\*c", "abc", False),
        ("Name", r"C:\Windows\\*", r"c:\windows\system32", True),  # "\\" then a wildcard
        ("Name", r"C:\Windows\*", r"c:\windows\system32", False),  # "\*" is a literal *
        ("Name", r"C:\Windows\*", r"c:\windows*", True),
        ("Name", r"\\server\share", r"\server\share", True),  # "\\" is one backslash
        # contains / startswith / endswith
        ("Name|contains", "mimi", "xMIMIKATZx", True),
        ("Name|contains", "mimi", "kiwi", False),
        ("Name|startswith", "C:\\Users\\", "c:\\users\\bob\\a.exe", True),
        ("Name|startswith", "C:\\Users\\", "d:\\users\\bob", False),
        ("Name|endswith", "\\rundll32.exe", "C:\\Windows\\System32\\RUNDLL32.EXE", True),
        ("Name|endswith", "\\rundll32.exe", "C:\\evil\\notrundll32.exe", False),
        ("Name|endswith", ["\\a.exe", "\\b.exe"], "C:\\b.exe", True),
        ("Name|contains", "a*c", "xxabbbcxx", True),
        # all: every value must match
        ("Name|contains|all", ["-nop", "-enc"], "powershell -nop -enc AAA", True),
        ("Name|contains|all", ["-nop", "-enc"], "powershell -nop", False),
        # windash: a flag's dash may also be a slash or a Unicode dash
        ("Name|windash|contains", " -enc ", "powershell /enc AAA", True),
        ("Name|windash|contains", " -enc ", "powershell \u2013enc AAA", True),
        ("Name|windash|contains", " -enc ", "powershell -enc AAA", True),
        ("Name|windash|contains", " -enc ", "powershell xenc AAA", False),
        ("Name|windash|contains", "re-run", "re/run", False),  # a dash inside a word stays
        # cased
        ("Name|cased", "Abc", "Abc", True),
        ("Name|cased", "Abc", "abc", False),
        ("Name|contains|cased", "Abc", "xAbcx", True),
        ("Name|contains|cased", "Abc", "xabcx", False),
        # re: case-sensitive unless |i; |m and |s change ^ and .
        ("Name|re", r"^a\d+$", "a123", True),
        ("Name|re", r"^a\d+$", "A123", False),
        ("Name|re|i", r"^a\d+$", "A123", True),
        ("Name|re", r"^two$", "one\ntwo", False),
        ("Name|re|m", r"^two$", "one\ntwo", True),
        ("Name|re", r"one.two", "one\ntwo", False),
        ("Name|re|s", r"one.two", "one\ntwo", True),
        ("Name|re", r"b\d", "ab1c", True),  # unanchored: search, not full match
        # cidr
        ("Name|cidr", "10.0.0.0/8", "10.1.2.3", True),
        ("Name|cidr", "10.0.0.0/8", "11.0.0.1", False),
        ("Name|cidr", ["10.0.0.0/8", "192.168.0.0/16"], "192.168.1.1", True),
        ("Name|cidr", "fe80::/10", "fe80::1", True),
        ("Name|cidr", "10.0.0.0/8", "not an ip", False),
        # null and empty
        ("Name", None, "", True),
        ("Name", None, "x", False),
        ("Name", "", "", True),
        ("Name", "", "x", False),
    ],
)
def test_value_modifiers(field: str, value: Any, logged: str, expected: bool):
    assert hits(one(field, value), sec(Name=logged)) is expected


def test_null_and_missing_fields():
    assert hits(one("Name", None), sec(Other="x"))  # absent counts as null
    assert not hits(one("Name", "x"), sec(Other="x"))  # absent never equals a value
    assert not hits(one("Name|contains", ""), sec(Other="x"))


def test_exists():
    assert hits(one("Name|exists", True), sec(Name="x"))
    assert not hits(one("Name|exists", True), sec(Other="x"))
    assert hits(one("Name|exists", False), sec(Other="x"))
    with pytest.raises(SigmaUnsupported, match="exists"):
        one("Name|exists", "yes")


def test_keywords_search_every_field():
    r = rule({"keywords": ["sekurlsa", "lsadump::*"], "condition": "keywords"})
    assert hits(r, sec(CommandLine="mimikatz.exe sekurlsa::logonpasswords"))
    assert hits(r, sec(Script="... LSADUMP::dcsync ..."))
    assert not hits(r, sec(CommandLine="notepad.exe"))
    every = rule({"keywords": {"|all": ["mimi", "katz"]}, "condition": "keywords"})
    assert hits(every, sec(A="mimi", B="katz"))
    assert not hits(every, sec(A="mimi"))


def test_list_of_maps_is_or_and_a_map_is_and():
    r = rule(
        {
            "selection": [
                {"Image|endswith": "\\rundll32.exe"},
                {"OriginalFileName": "RUNDLL32.EXE", "Company": "Microsoft"},
            ],
            "condition": "selection",
        }
    )
    assert hits(r, sec(Image="C:\\x\\rundll32.exe"))
    assert hits(r, sec(OriginalFileName="rundll32.exe", Company="Microsoft"))
    assert not hits(r, sec(OriginalFileName="rundll32.exe", Company="Evil"))


@pytest.mark.parametrize(
    ("key", "value", "reason"),
    [
        ("Name|base64offset|contains", "x", "modifier |base64offset"),
        ("Name|fieldref", "Other", "modifier |fieldref"),
        ("Name|i", "x", "modifier |i, |m or |s without |re"),
        ("Name|re", "(unclosed", "regex Python cannot compile"),
        ("Name|cidr", "not-a-network", "invalid cidr value"),
        ("Name", [], "empty value list"),
    ],
)
def test_unsupported_values_are_reported(key: str, value: Any, reason: str):
    with pytest.raises(SigmaUnsupported) as caught:
        one(key, value)
    assert caught.value.reason == reason


# --------------------------------------------------------------------------- conditions

SELECTIONS = {
    "sel_a": {"A": "1"},
    "sel_b": {"B": "1"},
    "filter_c": {"C": "1"},
    "_helper": {"D": "1"},
}


@pytest.mark.parametrize(
    ("condition", "fields", "expected"),
    [
        ("sel_a", {"A": "1"}, True),
        ("sel_a and sel_b", {"A": "1"}, False),
        ("sel_a and sel_b", {"A": "1", "B": "1"}, True),
        ("sel_a or sel_b", {"B": "1"}, True),
        ("sel_a or sel_b", {"C": "1"}, False),
        ("not sel_a", {"B": "1"}, True),
        ("not sel_a", {"A": "1"}, False),
        ("sel_a and not filter_c", {"A": "1", "C": "1"}, False),
        ("sel_a and not filter_c", {"A": "1"}, True),
        ("(sel_a or sel_b) and not filter_c", {"B": "1"}, True),
        ("(sel_a or sel_b) and not filter_c", {"B": "1", "C": "1"}, False),
        ("sel_a or sel_b and filter_c", {"A": "1"}, True),  # and binds tighter than or
        ("(sel_a or sel_b) and filter_c", {"A": "1"}, False),
        ("not (sel_a or sel_b)", {"C": "1"}, True),
        ("SEL_A", {"A": "1"}, None),  # identifiers are case-sensitive: unknown name
        ("1 of sel_*", {"B": "1"}, True),
        ("1 of sel_*", {"C": "1"}, False),
        ("all of sel_*", {"A": "1"}, False),
        ("all of sel_*", {"A": "1", "B": "1"}, True),
        ("1 of sel_* and not 1 of filter_*", {"A": "1", "C": "1"}, False),
        ("1 of them", {"C": "1"}, True),
        ("1 of them", {"D": "1"}, False),  # "them" leaves out names starting with _
        ("all of them", {"A": "1", "B": "1", "C": "1"}, True),
        ("all of them", {"A": "1", "B": "1"}, False),
        ("_helper", {"D": "1"}, True),  # but they can be named directly
        ("sel_a AND NOT filter_c", {"A": "1"}, True),  # keywords in any case
    ],
)
def test_conditions(condition: str, fields: dict[str, str], expected: bool | None):
    detection = {**SELECTIONS, "condition": condition}
    if expected is None:
        with pytest.raises(SigmaUnsupported, match="condition names no selection"):
            rule(detection)
        return
    assert hits(rule(detection), sec(**fields)) is expected


def test_condition_list_means_any():
    r = rule({**SELECTIONS, "condition": ["sel_a", "sel_b and filter_c"]})
    assert hits(r, sec(A="1"))
    assert hits(r, sec(B="1", C="1"))
    assert not hits(r, sec(B="1"))


@pytest.mark.parametrize(
    ("condition", "reason"),
    [
        ("sel_a | count() by B > 5", "aggregation in condition"),
        ("sel_a near sel_b", "near (temporal) condition"),
        ("sel_a and", "condition syntax"),
        ("(sel_a or sel_b", "condition syntax"),
        ("sel_a sel_b", "condition syntax"),
        ("1 of nothing_*", "condition names no selection"),
        ("missing", "condition names no selection"),
    ],
)
def test_bad_conditions_are_reported(condition: str, reason: str):
    with pytest.raises(SigmaUnsupported) as caught:
        rule({**SELECTIONS, "condition": condition})
    assert caught.value.reason == reason


# --------------------------------------------------------------------------- logsources


def proc_rule(**selection: Any) -> Rule:
    return rule(
        {"selection": selection, "condition": "selection"},
        {"product": "windows", "category": "process_creation"},
    )


def test_process_creation_reads_sysmon_1_and_security_4688():
    r = proc_rule(**{"Image|endswith": "\\whoami.exe", "ParentImage|endswith": "\\cmd.exe"})
    sysmon = make_event(
        1, SYSMON, Image="C:\\Windows\\whoami.exe", ParentImage="C:\\Windows\\cmd.exe"
    )
    security = make_event(
        4688,
        NewProcessName="C:\\Windows\\whoami.exe",
        ParentProcessName="C:\\Windows\\cmd.exe",
    )
    assert hits(r, sysmon)
    assert hits(r, security)
    assert not hits(r, make_event(1, "Security", Image="C:\\Windows\\whoami.exe"))  # wrong log
    assert not hits(r, make_event(4689, NewProcessName="C:\\Windows\\whoami.exe"))


def test_4688_process_ids_are_mapped_not_guessed():
    # In 4688, "ProcessId" is the parent; Sigma's ProcessId is NewProcessId there.
    r = proc_rule(ProcessId="0x10", ParentProcessId="0x4")
    assert hits(r, make_event(4688, NewProcessId="0x10", ProcessId="0x4"))
    assert not hits(r, make_event(4688, NewProcessId="0x4", ProcessId="0x10"))


def test_fields_4688_does_not_log_never_match_there():
    r = proc_rule(OriginalFileName="whoami.exe")
    assert hits(r, make_event(1, SYSMON, OriginalFileName="whoami.exe"))
    assert not hits(r, make_event(4688, NewProcessName="C:\\Windows\\whoami.exe"))


@pytest.mark.parametrize(
    ("category", "event_id", "channel", "extra", "expected"),
    [
        ("process_access", 10, SYSMON, {}, True),
        ("process_access", 1, SYSMON, {}, False),
        ("file_event", 11, SYSMON, {}, True),
        ("network_connection", 3, SYSMON, {}, True),
        ("image_load", 7, SYSMON, {}, True),
        ("registry_set", 13, SYSMON, {}, True),
        ("registry_event", 12, SYSMON, {}, True),
        ("registry_event", 14, SYSMON, {}, True),
        ("registry_add", 12, SYSMON, {"EventType": "CreateKey"}, True),
        ("registry_add", 12, SYSMON, {"EventType": "DeleteKey"}, False),
        ("registry_delete", 12, SYSMON, {"EventType": "DeleteValue"}, True),
        ("ps_script", 4104, "Microsoft-Windows-PowerShell/Operational", {}, True),
        ("ps_script", 4103, "Microsoft-Windows-PowerShell/Operational", {}, False),
        ("ps_script", 4104, "Windows PowerShell", {}, False),
    ],
)
def test_category_logsources(
    category: str, event_id: int, channel: str, extra: dict[str, str], expected: bool
):
    r = rule(
        {"selection": {"Marker": "x"}, "condition": "selection"},
        {"product": "windows", "category": category},
    )
    assert hits(r, make_event(event_id, channel, Marker="x", **extra)) is expected


def test_service_logsources_and_envelope_fields():
    r = rule(
        {
            "selection": {"EventID": 7045, "Provider_Name": "Service Control Manager"},
            "condition": "selection",
        },
        {"product": "windows", "service": "system"},
    )
    assert hits(r, make_event(7045, "System", provider="Service Control Manager"))
    assert not hits(r, make_event(7045, "Security", provider="Service Control Manager"))
    assert not hits(r, make_event(7040, "System", provider="Service Control Manager"))
    assert r.logic.selectors[0].event_ids() == frozenset({7045})


def test_classic_powershell_data_is_joined():
    r = rule(
        {
            "selection": {"Data|contains": "HostApplication=powershell -enc"},
            "condition": "selection",
        },
        {"product": "windows", "category": "ps_classic_start"},
    )
    record = make_record(400, "Windows PowerShell")
    record["Event"]["EventData"] = {
        "Data": ["Available", "None", "HostApplication=powershell -enc AAA"]
    }
    from vigil.parsing import normalise

    assert hits(r, normalise(record))


@pytest.mark.parametrize(
    ("logsource", "reason"),
    [
        ({"product": "linux", "category": "process_creation"}, "logsource product linux"),
        ({"product": "windows", "category": "file_access"}, "logsource category file_access"),
        ({"product": "windows", "service": "ldap"}, "logsource service ldap"),
        ({"product": "windows"}, "logsource without category or service"),
    ],
)
def test_unknown_logsources_are_reported(logsource: dict[str, str], reason: str):
    with pytest.raises(SigmaUnsupported) as caught:
        rule({"selection": {"A": "1"}, "condition": "selection"}, logsource)
    assert caught.value.reason == reason


# --------------------------------------------------------------------------- rule metadata


def test_level_tags_and_texts_become_a_vigil_rule():
    r = rule(
        {"selection": {"A": "1"}, "condition": "selection"},
        level="informational",
        tags=[
            "attack.credential-access",
            "attack.stealth",
            "attack.t1003.001",
            "attack.T1055",
            "attack.s0002",
            "detection.threat-hunting",
        ],
        falsepositives=["Admin tools", None],
        references="https://example.org/a",
        author="Someone",
        status="test",
        description="  Spread\n over lines ",
    )
    assert r.source == "sigma"
    assert r.label == "sigma: Test rule"
    assert r.id == "00000000-0000-0000-0000-000000000001"
    assert r.severity is Severity.LOW
    assert [t.id for t in r.techniques] == ["T1003.001", "T1055"]
    assert r.techniques[0].tactics == ("credential-access", "stealth")
    assert r.techniques[0].name == "OS Credential Dumping: LSASS Memory"  # known from built-ins
    assert r.techniques[1].name == ""  # Sigma tags carry no names
    assert r.primary_tactic == "credential-access"
    assert r.false_positives == ("Admin tools",)
    assert r.references == ("https://example.org/a",)
    assert r.description == "Spread over lines"
    meta = dict(r.meta)
    assert meta["Sigma ID"] == r.id
    assert meta["Logsource"] == "windows/security"
    assert meta["Author"] == "Someone"


@pytest.mark.parametrize(
    ("level", "severity"),
    [("low", Severity.LOW), ("medium", Severity.MEDIUM), ("critical", Severity.CRITICAL)],
)
def test_levels(level: str, severity: Severity):
    assert rule({"s": {"A": "1"}, "condition": "s"}, level=level).severity is severity


def test_log_clearing_rules_cover_tracks_like_the_built_in_one():
    clear = rule({"s": {"EventID": 1102}, "condition": "s"}, tags=["attack.t1070.001"])
    other = rule({"s": {"EventID": 1102}, "condition": "s"}, tags=["attack.t1070.004"])
    newer = rule({"s": {"EventID": 1102}, "condition": "s"}, tags=["attack.t1685.005"])
    assert clear.covers_tracks
    assert newer.covers_tracks
    assert not other.covers_tracks


def test_rule_without_attack_tags_has_no_tactic():
    r = rule({"s": {"A": "1"}, "condition": "s"}, tags=["detection.emerging-threats"])
    assert r.techniques == ()
    assert r.primary_tactic == ""


@pytest.mark.parametrize(
    ("doc", "reason"),
    [
        ({"title": "x", "correlation": {"type": "event_count"}}, "correlation rule"),
        ({"title": "x", "logsource": {}, "filter": {}}, "filter rule"),
        ({"title": "x", "logsource": {"product": "windows"}}, "not a Sigma rule"),
        (["a", "list"], "not a Sigma rule"),
    ],
)
def test_documents_that_are_not_runnable_rules(doc: Any, reason: str):
    with pytest.raises(SigmaUnsupported) as caught:
        parse_sigma(doc)
    assert caught.value.reason == reason


def test_timeframe_and_deprecated_rules_are_skipped():
    with pytest.raises(SigmaUnsupported, match="timeframe"):
        rule({"s": {"A": "1"}, "timeframe": "5m", "condition": "s"})
    with pytest.raises(SigmaUnsupported, match="status deprecated"):
        rule({"s": {"A": "1"}, "condition": "s"}, status="deprecated")


# --------------------------------------------------------------------------- status filter


def test_default_statuses_are_stable_and_test():
    assert frozenset({"stable", "test"}) == DEFAULT_STATUSES
    detection = {"s": {"A": "1"}, "condition": "s"}
    for status in ("stable", "test", "STABLE"):
        assert rule(detection, status=status).meta
    assert rule(detection).meta  # no status: a local rule, always loaded
    for status in ("experimental", "deprecated", "unsupported"):
        with pytest.raises(SigmaUnsupported) as caught:
            rule(detection, status=status)
        assert caught.value.reason == f"status {status}"


def test_statuses_can_be_widened_or_narrowed():
    doc = {
        "title": "t",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {"s": {"A": "1"}, "condition": "s"},
        "status": "experimental",
    }
    assert parse_sigma(doc, statuses=frozenset({"experimental"})).title == "t"
    with pytest.raises(SigmaUnsupported, match="status test"):
        parse_sigma({**doc, "status": "test"}, statuses=frozenset({"stable"}))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("stable,test", {"stable", "test"}),
        (" Stable , EXPERIMENTAL ", {"stable", "experimental"}),
        ("deprecated", {"deprecated"}),
    ],
)
def test_parse_statuses(text: str, expected: set[str]):
    assert parse_statuses(text) == expected


@pytest.mark.parametrize(("text", "message"), [("stable,beta", "beta"), (" , ", "no Sigma status")])
def test_parse_statuses_rejects_bad_input(text: str, message: str):
    with pytest.raises(ValueError, match=message):
        parse_statuses(text)


def test_load_sigma_counts_status_skips_like_other_reasons(tmp_path: Path):
    write(tmp_path, "stable.yml", GOOD + "status: stable\n")
    write(tmp_path, "exp.yml", GOOD.replace("1111-1111", "2222-2222") + "status: experimental\n")
    write(tmp_path, "exp2.yml", GOOD.replace("1111-1111", "3333-3333") + "status: experimental\n")
    write(tmp_path, "dep.yml", GOOD.replace("1111-1111", "4444-4444") + "status: deprecated\n")
    result = load_sigma([tmp_path])
    assert [r.title for r in result.rules] == ["Whoami"]
    assert result.reasons() == [("status experimental", 2), ("status deprecated", 1)]
    wide = load_sigma([tmp_path], statuses=frozenset({"stable", "experimental"}))
    assert len(wide.rules) == 3


def test_cli_sigma_status_option(tmp_path: Path):
    write(tmp_path, "exp.yml", GOOD + "status: experimental\n")
    result = runner.invoke(app, ["rules", "--no-builtin", "--sigma", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "0 rules loaded" in result.output
    assert "status experimental" in result.output
    result = runner.invoke(
        app,
        ["rules", "--no-builtin", "--sigma", str(tmp_path), "--sigma-status", "test,experimental"],
    )
    assert result.exit_code == 0, result.output
    assert "1 rules loaded" in result.output
    bad = runner.invoke(app, ["rules", "--sigma", str(tmp_path), "--sigma-status", "beta"])
    assert bad.exit_code == 2
    assert "unknown Sigma status beta" in bad.output


# --------------------------------------------------------------------------- incident level


def _level_rules(tmp_path: Path, low_level: str = "low") -> list[Rule]:
    """Two Sigma rules on the same whoami event: one high, one ``low_level``."""
    tmp_path.mkdir(exist_ok=True)
    write(tmp_path, "high.yml", GOOD.replace("level: medium", "level: high"))
    write(
        tmp_path,
        "low.yml",
        GOOD.replace("1111-1111", "2222-2222")
        .replace("title: Whoami", "title: Whoami low")
        .replace("level: medium", f"level: {low_level}"),
    )
    return load_sigma([tmp_path]).rules


def test_low_sigma_detections_do_not_create_incidents(tmp_path: Path, logs: Path):
    from vigil.scan import ScanSettings, run_scan

    rules = _level_rules(tmp_path / "rules")
    default = run_scan(logs, rules)
    assert len(default.detections) == 2  # still listed
    assert default.incidents == []
    assert default.settings.sigma_incident_level is Severity.MEDIUM
    low = run_scan(logs, rules, settings=ScanSettings(sigma_incident_level=Severity.LOW))
    assert len(low.incidents) == 1
    high_only = run_scan(logs, rules, settings=ScanSettings(sigma_incident_level=Severity.HIGH))
    assert high_only.incidents == []


def test_medium_sigma_detections_still_link_by_default(tmp_path: Path, logs: Path):
    from vigil.scan import run_scan

    rules = _level_rules(tmp_path / "rules", low_level="medium")
    assert len(run_scan(logs, rules).incidents) == 1


def test_incident_level_never_applies_to_vigil_rules(builtin_low: Rule):
    from vigil.models import Detection
    from vigil.scan import ScanSettings, counts_for_incidents

    detection = Detection(rule=builtin_low, events=[make_event(1102)])
    strict = ScanSettings(sigma_incident_level=Severity.CRITICAL)
    assert builtin_low.severity is Severity.LOW
    assert counts_for_incidents(detection, strict)


@pytest.fixture
def builtin_low() -> Rule:
    from vigil.rules import BUILTIN_DIR, load_rules

    rules, _ = load_rules([BUILTIN_DIR])
    return next(r for r in rules if r.id == "event-log-cleared")


def test_cli_sigma_incident_level(tmp_path: Path, logs: Path):
    _level_rules(tmp_path / "rules")
    base = ["scan", str(logs), "--no-builtin", "--sigma", str(tmp_path / "rules")]
    out = tmp_path / "out.json"
    result = runner.invoke(app, [*base, "--json", str(out)])
    assert result.exit_code == 0, result.output
    assert "No incidents" in result.output
    assert "1 Sigma detections below medium are listed above but not used" in result.output
    data = json.loads(out.read_text())
    assert len(data["detections"]) == 2
    assert data["settings"]["sigma_incident_level"] == "medium"
    result = runner.invoke(app, [*base, "--sigma-incident-level", "low"])
    assert result.exit_code == 0, result.output
    assert "1 incidents" in result.output
    bad = runner.invoke(app, [*base, "--sigma-incident-level", "urgent"])
    assert bad.exit_code == 2


def test_report_notes_the_sigma_incident_level(tmp_path: Path, logs: Path):
    _level_rules(tmp_path / "rules")
    out = tmp_path / "r.md"
    result = runner.invoke(
        app,
        ["report", str(logs), "--sigma", str(tmp_path / "rules"), "--sigma-incident-level", "high"],
    )
    assert result.exit_code == 0, result.output
    result = runner.invoke(
        app, ["report", str(logs), "--sigma", str(tmp_path / "rules"), "-o", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert "Sigma detections below medium severity are listed" in out.read_text()


# --------------------------------------------------------------------------- loading


def write(folder: Path, name: str, text: str) -> None:
    (folder / name).write_text(textwrap.dedent(text), encoding="utf-8")


GOOD = """\
title: Whoami
id: 11111111-1111-1111-1111-111111111111
logsource: {product: windows, category: process_creation}
detection:
    selection: {Image|endswith: '\\\\whoami.exe'}
    condition: selection
level: medium
tags: [attack.discovery, attack.t1033]
"""


def test_load_sigma_reports_every_skip_and_never_raises(tmp_path: Path):
    write(tmp_path, "good.yml", GOOD)
    write(tmp_path, "dupe.yml", GOOD)
    write(tmp_path, "b64.yml", GOOD.replace("Image|endswith", "Image|base64offset|contains"))
    write(tmp_path, "access.yml", GOOD.replace("process_creation", "file_access"))
    write(tmp_path, "corr.yml", "title: c\ncorrelation: {type: event_count}\n")
    write(tmp_path, "bad.yml", "title: [unclosed\n")
    write(tmp_path, "multi.yml", GOOD + "---\n" + GOOD)
    write(
        tmp_path,
        "weird.yml",
        GOOD.replace("selection: {Image|endswith: '\\\\whoami.exe'}", "selection: 5.5"),
    )
    (tmp_path / "notes.txt").write_text("not a rule")
    result = load_sigma([tmp_path, tmp_path / "missing"])
    assert [r.title for r in result.rules] == ["Whoami"]
    assert result.files == 8
    reasons = dict(result.reasons())
    assert reasons == {
        "duplicate id": 1,
        "modifier |base64offset": 1,
        "logsource category file_access": 1,
        "correlation rule": 1,
        "invalid YAML": 1,
        "multi-document rule (action: global)": 1,
        "selection shape": 1,
        "path not found": 1,
    }
    skipped = {s.path.name: s for s in result.skipped}
    assert skipped["b64.yml"].title == "Whoami"
    assert "Image|base64offset|contains" in skipped["b64.yml"].detail


# --------------------------------------------------------------------------- engine


def test_engine_runs_sigma_rules_with_reasons_and_details():
    r = proc_rule(**{"Image|endswith": "\\whoami.exe"})
    event = make_event(
        1,
        SYSMON,
        Image="C:\\Windows\\System32\\whoami.exe",
        CommandLine="whoami /all",
        ParentImage="C:\\Windows\\cmd.exe",
    )
    engine = Engine([r])
    engine.feed(event)
    [detection] = engine.finish()
    assert detection.reasons[0] == "Sigma condition: selection"
    assert "selection: Image|endswith \\whoami.exe: C:\\Windows\\System32\\whoami.exe" in (
        detection.reasons
    )
    assert detection.details == "whoami /all (parent C:\\Windows\\cmd.exe)"


def test_index_offers_rules_on_every_alternative():
    """A rule filed under file names must still fire through any of its alternatives,
    including ones the index cannot use (contains), and rules with "not" only."""
    by_name = proc_rule(**{"Image|endswith": ["\\a.exe", "\\b.exe"]})
    either = rule(
        {
            "img": [{"Image|endswith": "\\c.exe"}, {"OriginalFileName": "C.EXE"}],
            "cli": {"CommandLine|contains": "evil"},
            "condition": "img or cli",
        },
        {"product": "windows", "category": "process_creation"},
    )
    negative = rule(
        {"filter": {"Image|endswith": "\\safe.exe"}, "condition": "not filter"},
        {"product": "windows", "category": "process_creation"},
    )
    events = {
        "b": make_event(1, SYSMON, Image="C:\\x\\B.EXE"),
        "renamed": make_event(1, SYSMON, Image="C:\\x\\renamed.exe", OriginalFileName="c.exe"),
        "cli": make_event(1, SYSMON, Image="C:\\x\\z.exe", CommandLine="run evil"),
        "safe": make_event(1, SYSMON, Image="C:\\x\\safe.exe"),
    }
    engine = Engine([by_name, either, negative])
    for event in events.values():
        engine.feed(event)
    fired = {(d.rule.id, d.events[0].get("Image")) for d in engine.finish()}
    assert (by_name.id, "C:\\x\\B.EXE") in fired
    assert (either.id, "C:\\x\\renamed.exe") in fired
    assert (either.id, "C:\\x\\z.exe") in fired
    assert (negative.id, "C:\\x\\safe.exe") not in fired
    assert (negative.id, "C:\\x\\z.exe") in fired


# --------------------------------------------------------------------------- CLI


@pytest.fixture
def sigma_dir(tmp_path: Path) -> Path:
    folder = tmp_path / "sigma"
    folder.mkdir()
    write(folder, "good.yml", GOOD)
    write(folder, "b64.yml", GOOD.replace("Image|endswith", "Image|base64offset|contains"))
    write(
        folder,
        "b64-2.yml",
        GOOD.replace("Image|endswith", "Image|base64offset|contains").replace(
            "1111-1111", "2222-2222"
        ),
    )
    write(folder, "corr.yml", "title: c\ncorrelation: {type: event_count}\n")
    return folder


@pytest.fixture
def logs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    folder = tmp_path / "logs"
    folder.mkdir()
    (folder / "pc.evtx").write_bytes(b"")
    record = make_record(1, SYSMON, Image="C:\\Windows\\System32\\whoami.exe", CommandLine="whoami")
    monkeypatch.setattr(reader_mod, "_open", lambda _p: FakeParser([as_item(record, 1)]))
    return folder


def test_rules_command_summarises_sigma(sigma_dir: Path):
    result = runner.invoke(app, ["rules", "--no-builtin", "--sigma", str(sigma_dir)])
    assert result.exit_code == 0, result.output
    assert "4 files, 1 rules loaded (1 medium), 3 skipped" in result.output
    assert "windows/process_creation" in result.output
    lines = [line for line in result.output.splitlines() if "modifier |base64offset" in line]
    assert lines and "2" in lines[0]
    assert "correlation rule" in result.output
    listed = runner.invoke(app, ["rules", "--no-builtin", "--sigma", str(sigma_dir), "--skipped"])
    assert "Skipped files" in listed.output
    assert "b64-2.yml" in listed.output


def test_scan_marks_sigma_detections(sigma_dir: Path, logs: Path, tmp_path: Path):
    out = tmp_path / "out.json"
    result = runner.invoke(app, ["scan", str(logs), "--sigma", str(sigma_dir), "--json", str(out)])
    assert result.exit_code == 0, result.output
    assert "sigma: 1 rules loaded; 3 skipped" in result.output
    assert "sigma: Whoami" in result.output
    [detection] = json.loads(out.read_text())["detections"]
    assert detection["source"] == "sigma"
    assert detection["rule_id"] == "11111111-1111-1111-1111-111111111111"
    assert detection["title"] == "Whoami"
    assert detection["label"] == "sigma: Whoami"


def test_report_marks_sigma_and_adds_the_limitation(sigma_dir: Path, logs: Path, tmp_path: Path):
    out = tmp_path / "r.md"
    result = runner.invoke(
        app, ["report", str(logs), "--no-builtin", "--sigma", str(sigma_dir), "-o", str(out)]
    )
    assert result.exit_code == 0, result.output
    text = out.read_text()
    assert "with 1 Sigma rules." in text
    assert "| sigma: Whoami |" in text
    assert "Vigil's own Sigma loader" in text


def test_bad_sigma_paths_exit_2(tmp_path: Path, logs: Path):
    missing = runner.invoke(app, ["scan", str(logs), "--sigma", str(tmp_path / "nope")])
    assert missing.exit_code == 2
    assert "Sigma path not found" in missing.output
    empty = tmp_path / "empty"
    empty.mkdir()
    assert runner.invoke(app, ["scan", str(logs), "--sigma", str(empty)]).exit_code == 2


# --------------------------------------------------------------------------- SigmaHQ


@pytest.fixture
def sigmahq() -> Path:
    if not SIGMA_RULES.is_dir():
        pytest.skip("SigmaHQ rules not downloaded (python scripts/get_samples.py --sigma)")
    return SIGMA_RULES


def find(folder: Path, title: str) -> Rule:
    for path in folder.rglob("*.yml"):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if doc.get("title") == title:
            return parse_sigma(doc, path)
    raise AssertionError(f"no SigmaHQ rule titled {title!r}")


@pytest.mark.samples
def test_sigmahq_powershell_module_file_created(sigmahq: Path):
    r = find(sigmahq, "Potential Suspicious PowerShell Module File Created")
    assert dict(r.meta)["Logsource"] == "windows/file_event"
    modules = "C:\\Users\\bob\\Documents\\WindowsPowerShell\\Modules\\"
    # The rule's values are '\\WindowsPowerShell\\Modules\\*\.ps' (and \.dll). In Sigma
    # "\\" is one backslash and "\." a backslash and a dot, so it matches a path that
    # ends in "\.ps" right under a module folder, exactly as pySigma reads it.
    assert hits(r, make_event(11, SYSMON, TargetFilename=modules + "evil\\.ps"))
    assert hits(r, make_event(11, SYSMON, TargetFilename=modules + "evil\\.DLL"))
    assert not hits(r, make_event(11, SYSMON, TargetFilename=modules + "evil\\evil.psm1"))
    assert not hits(r, make_event(11, SYSMON, TargetFilename="C:\\temp\\x\\.ps"))
    assert not hits(r, make_event(1, SYSMON, TargetFilename=modules + "evil\\.ps"))


@pytest.mark.samples
def test_sigmahq_impacket_psexec_service(sigmahq: Path):
    r = find(sigmahq, "Metasploit Or Impacket Service Installation Via SMB PsExec")
    assert r.severity is Severity.HIGH

    def service(name: str, path: str = "%systemroot%\\AbCdEfGh.exe", **extra: Any) -> Event:
        fields = {"ServiceType": "0x10", "ServiceStartType": "3", **extra}
        return make_event(4697, ServiceName=name, ServiceFileName=path, **fields)

    assert hits(r, service("qWeRtYuI"))  # 8 random letters, 8-letter binary
    assert hits(r, service("abcd"))
    assert not hits(r, service("PSEXESVC"))  # the real PsExec service is filtered out
    assert not hits(r, service("abcde"))  # 5 letters
    assert not hits(r, service("qWeRtYuI", "%systemroot%\\abc.exe"))
    assert not hits(r, service("qWeRtYuI", "%SYSTEMROOT%\\AbCdEfGh.exe"))  # the regex is cased
    assert not hits(r, service("qWeRtYuI", ServiceStartType="2"))
    assert not hits(r, make_event(7045, ServiceName="qWeRtYuI"))


@pytest.mark.samples
def test_full_sigmahq_windows_set_loads_and_scans_in_seconds(sigmahq: Path, samples_dir: Path):
    from vigil.scan import run_scan

    start = time.perf_counter()
    loaded = load_sigma([sigmahq])
    load_time = time.perf_counter() - start
    assert len(loaded.rules) > 2000
    unsupported = [s for s in loaded.skipped if not s.reason.startswith("status ")]
    assert len(unsupported) < 50
    assert dict(loaded.reasons()).get("status experimental", 0) > 100
    start = time.perf_counter()
    result = run_scan(samples_dir, loaded.rules)
    scan_time = time.perf_counter() - start
    print(
        f"\nSigmaHQ: {len(loaded.rules)} rules loaded in {load_time:.2f}s, "
        f"{result.stats.events:,} events scanned in {scan_time:.2f}s"
    )
    # generous bounds, so a slow CI machine does not fail; the report records real timings
    assert load_time < 10
    assert scan_time < 30
    assert any(d.rule.title == "Process Memory Dump via RdrLeakDiag.EXE" for d in result.detections)


def test_tui_marks_sigma_detections_and_filters_by_source(sigma_dir: Path, logs: Path):
    import asyncio

    from textual.widgets import DataTable

    from tests.test_tui import loaded
    from vigil.rules import BUILTIN_DIR, load_rules
    from vigil.tui import VigilApp
    from vigil.tui.detections import DetectionsView

    native, _ = load_rules([BUILTIN_DIR])
    sigma = load_sigma([sigma_dir]).rules
    app = VigilApp(native + sigma, logs)

    async def go() -> None:
        async with app.run_test(size=(200, 50)) as pilot:
            main = await loaded(app, pilot)
            await pilot.press("2")
            table = main.query_one("#det-table", DataTable)
            assert table.row_count == 1
            assert "sigma: Whoami" in str(table.get_row_at(0)[3])
            view = main.query_one(DetectionsView)
            view.set_filter("source:builtin")
            await pilot.pause()
            assert table.row_count == 0
            view.set_filter("source:sigma")
            await pilot.pause()
            assert table.row_count == 1

    asyncio.run(go())
