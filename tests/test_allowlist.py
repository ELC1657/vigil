from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

import pytest
import yaml
from rich.console import Console
from typer.testing import CliRunner

from tests.conftest import FakeParser, as_item, make_event, make_record
from tests.test_cli import _spray_then_log_clear
from vigil import cli as cli_mod
from vigil.allowlist import (
    AllowEntry,
    Allowlist,
    AllowlistError,
    load_allowlist,
    parse_allowlist,
)
from vigil.cli import app
from vigil.models import Detection, Event
from vigil.parsing import reader as reader_mod
from vigil.report import build_report, render_html, render_markdown
from vigil.rules import BUILTIN_DIR, Rule, load_rules
from vigil.scan import ScanSettings, run_scan

runner = CliRunner()
EXAMPLE = Path(__file__).resolve().parent.parent / "docs" / "allowlist.example.yml"


@pytest.fixture(scope="module")
def builtin() -> dict[str, Rule]:
    rules, errors = load_rules([BUILTIN_DIR])
    assert not errors
    return {r.id: r for r in rules}


def allow(*entries: dict[str, Any]) -> Allowlist:
    return parse_allowlist({"allow": list(entries)})


def entry(**fields: Any) -> dict[str, Any]:
    return {"name": "e", "reason": "benign", "rules": "event-log-cleared", **fields}


def clear(user: str = "admin", computer: str = "DC01.corp.local", seconds: float = 0) -> Event:
    return make_event(
        1102,
        computer=computer,
        seconds=seconds,
        provider="Microsoft-Windows-Eventlog",
        SubjectUserName=user,
        SubjectDomainName="CORP",
    )


def detection(rule: Rule, *events: Event) -> Detection:
    return Detection(rule=rule, events=list(events))


# --------------------------------------------------------------------------- parsing


def test_example_file_is_valid_and_documents_every_key():
    allowlist = load_allowlist(EXAMPLE)
    assert len(allowlist.entries) >= 3
    assert allowlist.path == EXAMPLE
    text = EXAMPLE.read_text()
    for key in ("name", "reason", "rules", "match", "exclude", "host", "account"):
        assert key in text


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (None, "one key, 'allow'"),
        ({"allow": []}, "non-empty list"),
        ({"allow": [], "extra": 1}, "one key, 'allow'"),
        ({"allow": ["x"]}, "must be a mapping"),
        ({"allow": [{"reason": "r", "rules": "x"}]}, "'name' is required"),
        ({"allow": [{"name": "n", "rules": "x"}]}, "'reason' is required"),
        ({"allow": [{"name": "n", "reason": "r"}]}, "'rules' is required"),
        ({"allow": [{"name": "n", "reason": "r", "rules": []}]}, "'rules' is required"),
        ({"allow": [{"name": "n", "reason": "r", "rules": [1]}]}, "'rules' is required"),
        ({"allow": [entry(severity="low")]}, "unknown key(s) severity"),
        ({"allow": [entry(exclude=[{"computer": "x"}])]}, "'exclude' needs a 'match'"),
        ({"allow": [entry(match={"computer|near": "x"})]}, "unknown modifier"),
        ({"allow": [entry(match={})]}, "at least one condition"),
        ({"allow": [entry(match=[])]}, "must not be an empty list"),
        ({"allow": [entry(match={"computer": "a"}, exclude={"x": 1})]}, "must be a list"),
        ({"allow": [entry(), entry()]}, "duplicate entry name 'e'"),
    ],
)
def test_invalid_allowlists_are_rejected_with_a_clear_message(data: Any, message: str):
    with pytest.raises(AllowlistError) as caught:
        parse_allowlist(data)
    assert message in str(caught.value)


def test_errors_name_the_file_and_entry(tmp_path: Path):
    path = tmp_path / "allow.yml"
    path.write_text(yaml.safe_dump({"allow": [{"name": "nightly", "rules": "x"}]}))
    with pytest.raises(AllowlistError) as caught:
        load_allowlist(path)
    assert str(path) in str(caught.value)
    assert "allow[0] (nightly)" in str(caught.value)


def test_unreadable_and_invalid_yaml_files(tmp_path: Path):
    with pytest.raises(AllowlistError, match="cannot read"):
        load_allowlist(tmp_path / "missing.yml")
    bad = tmp_path / "bad.yml"
    bad.write_text("allow: [unclosed\n")
    with pytest.raises(AllowlistError, match="invalid YAML"):
        load_allowlist(bad)


# --------------------------------------------------------------------------- matching


def test_rules_by_id_title_or_any_case_insensitive(builtin: dict[str, Rule]):
    rule = builtin["event-log-cleared"]
    assert AllowEntry("a", "r", ("EVENT-LOG-CLEARED",)).applies_to(rule)
    assert AllowEntry("a", "r", (rule.title.upper(),)).applies_to(rule)
    assert AllowEntry("a", "r", ("*",)).applies_to(rule)
    assert not AllowEntry("a", "r", ("dcsync",)).applies_to(rule)


def test_rule_only_entry_suppresses_every_hit(builtin: dict[str, Rule]):
    rule = builtin["event-log-cleared"]
    kept, suppressed = allow(entry()).apply([detection(rule, clear())])
    assert kept == []
    assert [s.entry.name for s in suppressed] == ["e"]


def test_host_and_account_aliases(builtin: dict[str, Rule]):
    rule = builtin["event-log-cleared"]
    allowlist = allow(entry(match={"host|startswith": "dc01.", "account": "svc_backup"}))
    ok = detection(rule, clear("svc_backup"))
    other_user = detection(rule, clear("mallory"))
    other_host = detection(rule, clear("svc_backup", computer="WS01.corp.local"))
    kept, suppressed = allowlist.apply([ok, other_user, other_host])
    assert [s.detection for s in suppressed] == [ok]
    assert kept == [other_user, other_host]


def test_account_matches_the_target_account_too():
    allowlist = allow(entry(rules="*", match={"account": "bob"}))
    selector = allowlist.entries[0].selector
    assert selector is not None
    assert selector.test(make_event(4624, TargetUserName="bob")) is not None
    assert selector.test(make_event(4624, SubjectUserName="bob")) is not None
    assert selector.test(make_event(4624, SubjectUserName="eve", TargetUserName="x")) is None


def test_rule_fields_and_lists_work_as_in_rules():
    allowlist = allow(
        entry(
            rules="*",
            match=[
                {"process|endswith": "\\backup.exe", "command_line|contains": ["--nightly"]},
                {"CommandLine|re": "^sched(ule)?\\.exe"},
            ],
            exclude=[{"command_line|contains": "-enc"}],
        )
    )
    selector = allowlist.entries[0].selector
    assert selector is not None

    def proc(image: str, line: str) -> Event:
        return make_event(1, "Microsoft-Windows-Sysmon/Operational", Image=image, CommandLine=line)

    assert selector.test(proc("C:\\B\\Backup.exe", "backup.exe --nightly")) is not None
    assert selector.test(proc("C:\\B\\backup.exe", "backup.exe --nightly -enc AAA")) is None
    assert selector.test(proc("C:\\B\\backup.exe", "backup.exe --adhoc")) is None
    assert selector.test(proc("C:\\x.exe", "schedule.exe /run")) is not None


def test_partial_match_is_kept_with_a_note(builtin: dict[str, Rule]):
    rule = builtin["event-log-cleared"]
    mixed = detection(rule, clear("svc_backup"), clear("mallory", seconds=5))
    kept, suppressed = allow(entry(match={"account": "svc_backup"})).apply([mixed])
    assert suppressed == []
    assert kept == [mixed]
    assert "allowlist entry 'e' matched 1 of 2 events" in mixed.reasons[-1]


def test_first_matching_entry_wins(builtin: dict[str, Rule]):
    rule = builtin["event-log-cleared"]
    allowlist = allow(entry(name="first"), entry(name="second"))
    _, suppressed = allowlist.apply([detection(rule, clear())])
    assert suppressed[0].entry.name == "first"


def test_unused_entries_are_reported(builtin: dict[str, Rule]):
    allowlist = allow(entry(), entry(name="typo", rules="event-log-cleard"))
    assert [e.name for e in allowlist.unused(list(builtin.values()))] == ["typo"]


# --------------------------------------------------------------------------- scan and outputs


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "allow.yml"
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return path


LOG_CLEAR_BY_ADMIN = """\
    allow:
      - name: admin-log-rotation
        reason: Admin rotates the Security log weekly (CHG-7).
        rules: event-log-cleared
        match:
          host: DC01.corp.local
          account: admin
    """


@pytest.fixture
def spray_logs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    folder = tmp_path / "logs"
    folder.mkdir()
    (folder / "dc.evtx").write_bytes(b"")
    monkeypatch.setattr(reader_mod, "_open", lambda _p: FakeParser(_spray_then_log_clear()))
    return folder


def test_scan_moves_suppressed_hits_out_of_detections_and_incidents(
    spray_logs: Path, tmp_path: Path, builtin: dict[str, Rule]
):
    rules = list(builtin.values())
    plain = run_scan(spray_logs, rules)
    assert len(plain.incidents) == 1
    assert plain.suppressed == []

    allowlist = load_allowlist(_write(tmp_path, LOG_CLEAR_BY_ADMIN))
    result = run_scan(spray_logs, rules, settings=ScanSettings(allowlist=allowlist))
    assert [d.rule.id for d in result.detections] == ["password-spraying"]
    assert result.incidents == []  # one rule left: no incident
    assert [(s.detection.rule.id, s.entry.name) for s in result.suppressed] == [
        ("event-log-cleared", "admin-log-rotation")
    ]


def test_suppressed_repeats_are_grouped(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    (tmp_path / "dc.evtx").write_bytes(b"")
    clears = [
        as_item(
            make_record(
                1102,
                seconds=minutes * 60,
                provider="Microsoft-Windows-Eventlog",
                SubjectUserName="admin",
                SubjectDomainName="CORP",
            ),
            minutes,
        )
        for minutes in (0, 20, 40)
    ]
    monkeypatch.setattr(reader_mod, "_open", lambda _p: FakeParser(clears))
    rules, _ = load_rules([BUILTIN_DIR])
    allowlist = load_allowlist(_write(tmp_path, LOG_CLEAR_BY_ADMIN))
    result = run_scan(tmp_path, rules, settings=ScanSettings(allowlist=allowlist))
    assert result.detections == []
    assert len(result.suppressed) == 1
    assert result.suppressed[0].detection.occurrences == 3


def test_cli_lists_suppressed_hits_and_json(
    monkeypatch: pytest.MonkeyPatch, spray_logs: Path, tmp_path: Path
):
    monkeypatch.setattr(cli_mod, "console", Console(width=200))
    path = _write(tmp_path, LOG_CLEAR_BY_ADMIN)
    out = tmp_path / "out.json"
    result = runner.invoke(
        app, ["scan", str(spray_logs), "--allowlist", str(path), "--json", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert "1 suppressed by allowlist (not in detections or incidents)" in result.output
    assert "admin-log-rotation: Admin rotates the Security log weekly (CHG-7)." in result.output
    assert "1 detections" in result.output
    data = json.loads(out.read_text())
    assert [d["rule_id"] for d in data["detections"]] == ["password-spraying"]
    [item] = data["suppressed_by_allowlist"]
    assert item["allowlist_entry"] == "admin-log-rotation"
    assert item["rule_id"] == "event-log-cleared"
    assert item["events"][0]["event_id"] == 1102
    assert data["settings"]["allowlist"] == str(path)


def test_cli_without_allowlist_has_an_empty_suppressed_list(spray_logs: Path, tmp_path: Path):
    out = tmp_path / "out.json"
    result = runner.invoke(app, ["scan", str(spray_logs), "--json", str(out)])
    assert result.exit_code == 0, result.output
    assert "suppressed by allowlist" not in result.output
    data = json.loads(out.read_text())
    assert data["suppressed_by_allowlist"] == []
    assert data["settings"]["allowlist"] is None


def test_cli_warns_about_entries_naming_no_loaded_rule(spray_logs: Path, tmp_path: Path):
    path = _write(
        tmp_path,
        """\
        allow:
          - name: typo
            reason: r
            rules: event-log-cleard
        """,
    )
    result = runner.invoke(app, ["scan", str(spray_logs), "--allowlist", str(path)])
    assert result.exit_code == 0, result.output
    assert "entry 'typo' names no loaded rule" in result.output
    assert "Suppressed by allowlist: none" in result.output


def test_cli_rejects_a_bad_allowlist(spray_logs: Path, tmp_path: Path):
    path = _write(tmp_path, "allow:\n  - name: x\n")
    for command in ("scan", "report", "tui"):
        result = runner.invoke(app, [command, str(spray_logs), "--allowlist", str(path)])
        assert result.exit_code == 2, (command, result.output)
        assert "allowlist error" in result.output


def test_reports_have_a_suppressed_section(
    spray_logs: Path, tmp_path: Path, builtin: dict[str, Rule]
):
    allowlist = load_allowlist(_write(tmp_path, LOG_CLEAR_BY_ADMIN))
    result = run_scan(
        spray_logs, list(builtin.values()), settings=ScanSettings(allowlist=allowlist)
    )
    report = build_report(result, spray_logs)
    markdown = render_markdown(report)
    assert "## Suppressed by allowlist" in markdown
    assert "| **Suppressed by allowlist** | 1 (listed below) |" in markdown
    assert "admin-log-rotation | Admin rotates the Security log weekly (CHG-7). |" in markdown
    assert any("too broad hides real activity" in text for text in report.limitations)
    html = render_html(report)
    assert '<section id="suppressed">' in html
    assert '<a href="#suppressed">Suppressed</a>' in html
    assert "admin-log-rotation" in html


def test_reports_without_allowlist_have_no_suppressed_section(
    spray_logs: Path, builtin: dict[str, Rule]
):
    report = build_report(run_scan(spray_logs, list(builtin.values())), spray_logs)
    assert "Suppressed" not in render_markdown(report)
    assert 'id="suppressed"' not in render_html(report)


def test_report_command_counts_suppressed(spray_logs: Path, tmp_path: Path):
    path = _write(tmp_path, LOG_CLEAR_BY_ADMIN)
    out = tmp_path / "r.md"
    result = runner.invoke(
        app, ["report", str(spray_logs), "--allowlist", str(path), "-o", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert "1 suppressed by allowlist" in result.output
    assert "## Suppressed by allowlist" in out.read_text()


def test_tui_dashboard_lists_suppressed_hits(spray_logs: Path, tmp_path: Path):
    import asyncio

    from textual.widgets import Static

    from tests.test_tui import loaded, text
    from vigil.tui import VigilApp

    rules, _ = load_rules([BUILTIN_DIR])
    allowlist = load_allowlist(_write(tmp_path, LOG_CLEAR_BY_ADMIN))
    app_ = VigilApp(rules, spray_logs, settings=ScanSettings(allowlist=allowlist))

    async def go() -> None:
        async with app_.run_test(size=(200, 50)) as pilot:
            main = await loaded(app_, pilot)
            body = text(main.query_one("#suppressed-list", Static))
            assert "admin-log-rotation" in body
            assert "event-log-cleared" in body
            info = text(main.query_one("#scan-info", Static))
            assert "1 hits suppressed" in info

    asyncio.run(go())


@pytest.mark.samples
def test_example_allowlist_on_the_samples(samples_dir: Path, builtin: dict[str, Rule]):
    rules = list(builtin.values())
    plain = run_scan(samples_dir, rules)
    result = run_scan(samples_dir, rules, settings=ScanSettings(allowlist=load_allowlist(EXAMPLE)))
    assert {s.entry.name for s in result.suppressed} == {"sample-lab-log-resets"}
    assert len(result.detections) + len(result.suppressed) == len(plain.detections)
    assert all(
        "01566s-win16-ir" in s.detection.hosts[0] and s.detection.rule.id == "event-log-cleared"
        for s in result.suppressed
    )
