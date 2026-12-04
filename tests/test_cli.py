from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from rich.console import Console
from typer.testing import CliRunner

from tests.conftest import FakeParser, as_item, load_fixture, make_record
from vigil import cli as cli_mod
from vigil.cli import app
from vigil.parsing import reader as reader_mod

runner = CliRunner()


def test_missing_path_exits_1(tmp_path: Path):
    result = runner.invoke(app, ["scan", str(tmp_path / "nope")])
    assert result.exit_code == 1


def test_folder_without_evtx_exits_1(tmp_path: Path):
    result = runner.invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 1


def test_scan_summary_and_json(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    (tmp_path / "dc.evtx").write_bytes(b"")
    (tmp_path / "junk.evtx").write_bytes(b"")
    records = [
        as_item(load_fixture("security_4624_network"), 1),
        as_item(load_fixture("security_1102_cleared"), 2),
        as_item(load_fixture("sysmon_1_process"), 3),
    ]

    def fake_open(path: Path) -> FakeParser:
        if path.name == "junk.evtx":
            raise RuntimeError("Invalid EVTX file header magic")
        return FakeParser(records)

    monkeypatch.setattr(reader_mod, "_open", fake_open)
    out = tmp_path / "summary.json"
    result = runner.invoke(app, ["scan", str(tmp_path), "--json", str(out)])

    assert result.exit_code == 0, result.output
    assert "1 parsed, 1 skipped" in result.output
    data = json.loads(out.read_text())
    assert data["summary"]["events"] == 3
    assert data["summary"]["hosts"] == {"DC01.corp.local": 2, "WS01.corp.local": 1}
    assert data["summary"]["top_users"]["alice"] == 2
    assert data["parse"]["skipped_files"][0]["path"].endswith("junk.evtx")


@pytest.mark.samples
def test_scan_real_samples(samples_dir: Path):
    result = runner.invoke(app, ["scan", str(samples_dir)])
    assert result.exit_code == 0
    assert "278 parsed, 0 skipped" in result.output


def _spray_records():
    return [
        as_item(
            {
                "Event": {
                    "System": {
                        "Provider": {
                            "#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}
                        },
                        "EventID": 4625,
                        "TimeCreated": {"#attributes": {"SystemTime": f"2024-03-10T09:00:0{i}Z"}},
                        "EventRecordID": 100 + i,
                        "Channel": "Security",
                        "Computer": "DC01.corp.local",
                    },
                    "EventData": {
                        "TargetUserName": f"user{i}",
                        "IpAddress": "10.0.0.66",
                        "LogonType": 3,
                    },
                }
            },
            i,
        )
        for i in range(6)
    ]


def test_scan_reports_detections_in_json(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    (tmp_path / "dc.evtx").write_bytes(b"")
    monkeypatch.setattr(reader_mod, "_open", lambda _p: FakeParser(_spray_records()))
    out = tmp_path / "out.json"
    result = runner.invoke(app, ["scan", str(tmp_path), "--json", str(out)])
    assert result.exit_code == 0, result.output
    assert "password-spraying" in result.output
    detection = json.loads(out.read_text())["detections"][0]
    assert detection["rule_id"] == "password-spraying"
    assert detection["group"] == {"source_ip": "10.0.0.66"}
    assert len(detection["events"]) == 6
    assert detection["techniques"][0]["id"] == "T1110.003"


def test_min_severity_filters(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    (tmp_path / "dc.evtx").write_bytes(b"")
    monkeypatch.setattr(reader_mod, "_open", lambda _p: FakeParser(_spray_records()))
    result = runner.invoke(app, ["scan", str(tmp_path), "--min-severity", "critical"])
    assert result.exit_code == 0
    assert "No detections at critical or above" in result.output


def test_bad_severity_exits_2(tmp_path: Path):
    assert runner.invoke(app, ["scan", str(tmp_path), "-s", "urgent"]).exit_code == 2


def test_rules_command_lists_builtin_rules():
    result = runner.invoke(app, ["rules"])
    assert result.exit_code == 0
    assert "kerberoasting-rc4" in result.output


def test_broken_custom_rule_stops_the_scan(tmp_path: Path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "bad.yml").write_text("id: bad\ntitle: t\n")
    result = runner.invoke(app, ["rules", "--rules", str(rules)])
    assert result.exit_code == 2
    assert "missing required key" in result.output


def test_no_builtin_without_rules_exits_2():
    assert runner.invoke(app, ["rules", "--no-builtin"]).exit_code == 2


def test_scan_prints_top_and_notable_event_tables(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    (tmp_path / "dc.evtx").write_bytes(b"")
    records = [
        *_spray_records(),
        as_item(load_fixture("security_1102_cleared"), 50),
        as_item(load_fixture("sysmon_1_process"), 51),
    ]
    monkeypatch.setattr(reader_mod, "_open", lambda _p: FakeParser(records))
    result = runner.invoke(app, ["scan", str(tmp_path), "--top", "1"], terminal_width=200)
    assert result.exit_code == 0, result.output
    out = result.output

    assert "Top event IDs" in out
    assert "Notable events" in out
    # --top 1 keeps only the most common ID (4625 x6) in the top table, but the
    # notable table still lists the single 1102 with its meaning.
    top_section = out[out.index("Top event IDs") : out.index("Notable events")]
    assert "4625" in top_section and "1102" not in top_section
    notable_section = out[out.index("Notable events") :]
    assert "Security audit log was cleared" in notable_section
    assert "Failed logon" in notable_section
    assert "Sysmon" not in notable_section.split("detections")[0]  # Sysmon 1 is not notable
    # order: channels, hosts, top IDs, notable, detections (matched as whole title lines,
    # because "Channels" and "Hosts" also appear as rows in the overview)
    lines = [line.strip() for line in out.splitlines()]
    titles = ["Channels", "Hosts", "Top event IDs", "Notable events"]
    positions = [lines.index(t) for t in titles]
    positions.append(next(i for i, line in enumerate(lines) if re.match(r"\d+ detections", line)))
    assert positions == sorted(positions)


def test_details_column_truncates_but_json_keeps_full_text(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    long_path = (
        "C:\\Users\\bob\\AppData\\Local\\Temp\\" + "very_long_folder_name\\" * 6 + "dump.exe"
    )
    record = {
        "Event": {
            "System": {
                "Provider": {"#attributes": {"Name": "Microsoft-Windows-Sysmon"}},
                "EventID": 10,
                "TimeCreated": {"#attributes": {"SystemTime": "2024-03-10T09:00:00Z"}},
                "EventRecordID": 900,
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "Computer": "WS01",
            },
            "EventData": {
                "SourceImage": long_path,
                "TargetImage": "C:\\Windows\\system32\\lsass.exe",
                "GrantedAccess": "0x1fffff",
            },
        }
    }
    (tmp_path / "ws.evtx").write_bytes(b"")
    monkeypatch.setattr(reader_mod, "_open", lambda _p: FakeParser([as_item(record, 1)]))
    monkeypatch.setattr(cli_mod, "console", Console(width=250))  # room for the whole table
    out = tmp_path / "out.json"
    result = runner.invoke(app, ["scan", str(tmp_path), "--json", str(out)])
    assert result.exit_code == 0, result.output
    assert "Details" in result.output
    assert "…\\very_long_folder_name\\dump.exe (access 0x1fffff)" in result.output
    detection = json.loads(out.read_text())["detections"][0]
    assert detection["details"] == f"{long_path} (access 0x1fffff)"


def _spray_then_log_clear():
    clear = make_record(
        1102,
        seconds=5 * 60,
        record_id=999,
        provider="Microsoft-Windows-Eventlog",
        SubjectUserName="admin",
        SubjectDomainName="CORP",
    )
    return [*_spray_records(), as_item(clear, 99)]


def test_incidents_table_timeline_and_json(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    (tmp_path / "dc.evtx").write_bytes(b"")
    monkeypatch.setattr(reader_mod, "_open", lambda _p: FakeParser(_spray_then_log_clear()))
    monkeypatch.setattr(cli_mod, "console", Console(width=250))
    out = tmp_path / "out.json"
    result = runner.invoke(app, ["scan", str(tmp_path), "--timelines", "--json", str(out)])
    assert result.exit_code == 0, result.output
    assert (
        "1 incidents (2+ different rules linked within 1h; 0 detections stand alone)"
        in result.output
    )
    assert "password-spraying -> event-log-cleared" in result.output
    assert "INC-20240310-090000 timeline: high (highest detection)" in result.output
    assert "linked by: host DC01 (1 link)" in result.output

    data = json.loads(out.read_text())
    ids = [d["id"] for d in data["detections"]]
    assert ids == ["DET-001", "DET-002"]
    [incident] = data["incidents"]
    assert incident["id"] == "INC-20240310-090000"
    assert incident["severity"] == "high"
    assert incident["detections"] == ids
    assert [step["rule_id"] for step in incident["timeline"]] == [
        "password-spraying",
        "event-log-cleared",
    ]
    assert incident["tactics"] == ["credential-access", "defense-evasion"]


def test_incident_window_option(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    (tmp_path / "dc.evtx").write_bytes(b"")
    monkeypatch.setattr(reader_mod, "_open", lambda _p: FakeParser(_spray_then_log_clear()))
    result = runner.invoke(app, ["scan", str(tmp_path), "--incident-window", "2m"])
    assert result.exit_code == 0, result.output
    assert "No incidents (no two different rules linked within 2m)" in result.output


def test_min_severity_also_filters_incidents(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    (tmp_path / "dc.evtx").write_bytes(b"")
    monkeypatch.setattr(reader_mod, "_open", lambda _p: FakeParser(_spray_then_log_clear()))
    out = tmp_path / "out.json"
    result = runner.invoke(app, ["scan", str(tmp_path), "-s", "high", "--json", str(out)])
    assert result.exit_code == 0, result.output
    data = json.loads(out.read_text())
    assert "event-log-cleared" not in result.output.split("incidents")[0]
    # the low log clear is kept in the JSON because the high incident refers to it
    assert [d["rule_id"] for d in data["detections"]] == ["password-spraying", "event-log-cleared"]
    assert data["incidents"][0]["detections"] == ["DET-001", "DET-002"]


def test_bad_incident_window_exits_2(tmp_path: Path):
    assert runner.invoke(app, ["scan", str(tmp_path), "--incident-window", "soon"]).exit_code == 2


def test_repeated_rule_is_one_row_with_hits_and_last_seen(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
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
        for minutes in (0, 10, 25)
    ]
    (tmp_path / "dc.evtx").write_bytes(b"")
    monkeypatch.setattr(reader_mod, "_open", lambda _p: FakeParser(clears))
    monkeypatch.setattr(cli_mod, "console", Console(width=250))
    out = tmp_path / "out.json"
    result = runner.invoke(app, ["scan", str(tmp_path), "--json", str(out)])
    assert result.exit_code == 0, result.output
    assert "1 detections" in result.output
    assert "09:25:00" in result.output  # last seen
    assert "No incidents" in result.output  # one rule repeating is not an incident
    [detection] = json.loads(out.read_text())["detections"]
    assert detection["occurrences"] == 3
    assert detection["last_seen"] == "2024-03-10T09:25:00+00:00"
