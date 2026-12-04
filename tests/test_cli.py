from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.conftest import FakeParser, as_item, load_fixture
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
