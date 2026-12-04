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
