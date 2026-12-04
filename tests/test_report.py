"""`vigil report`: Markdown and self-contained HTML."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.conftest import FakeParser, as_item, make_record
from vigil.cli import app
from vigil.parsing import reader as reader_mod
from vigil.report.markdown import cell

runner = CliRunner()
HOSTILE = "<script>alert(1)</script>"


def _records() -> list[dict]:
    """A log clear before a spray (preceding), the spray, then a malicious service."""
    clear = make_record(
        1102, seconds=0, provider="Microsoft-Windows-Eventlog", SubjectUserName="admin"
    )
    spray = [
        make_record(
            4625,
            seconds=60 + i,
            TargetUserName=f"user{i}",
            IpAddress="10.0.0.66",
            LogonType=3,
            provider="Microsoft-Windows-Security-Auditing",
        )
        for i in range(6)
    ]
    service = make_record(
        7045,
        channel="System",
        seconds=300,
        provider="Service Control Manager",
        ServiceName=f"upd{HOSTILE}",
        ImagePath=f"cmd.exe /c echo | {HOSTILE}",
    )
    return [as_item(r, n) for n, r in enumerate([clear, *spray, service])]


@pytest.fixture
def logs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    folder = tmp_path / "logs"
    folder.mkdir()
    (folder / "dc.evtx").write_bytes(b"")
    records = _records()
    monkeypatch.setattr(reader_mod, "_open", lambda _p: FakeParser(records))
    return folder


def report(logs: Path, *args: str) -> str:
    result = runner.invoke(app, ["report", str(logs), *args])
    assert result.exit_code == 0, result.output
    return result.output


def test_markdown_report_has_every_section(logs: Path, tmp_path: Path):
    out = tmp_path / "r.md"
    report(logs, "-o", str(out))
    text = out.read_text()
    for heading in (
        "# Vigil report: logs",
        "## Summary",
        "## Incidents",
        "## Detections",
        "## ATT&CK techniques",
        "## Limitations",
    ):
        assert heading in text, heading
    assert "### INC-20240310-090000" in text
    assert "event-log-cleared (preceding activity) -> password-spraying" in text
    assert "- **Linked by:** host DC01" in text
    assert "event-log-cleared *(preceding activity)*" in text  # in the timeline
    assert "password-spraying" in text and "service-installed-suspicious-command" in text
    assert re.search(r"\| credential-access \| T1110\.003 .*\(1\)", text)
    assert "Offline only" in text


def test_markdown_never_lets_html_through(logs: Path, tmp_path: Path):
    out = tmp_path / "r.md"
    report(logs, "-o", str(out))
    text = out.read_text()
    assert "<script>" not in text
    assert "&lt;script>" in text


def test_markdown_cells_stay_in_their_column():
    assert cell("a | b\nc") == "a \\| b c"
    assert cell(r"C:\Windows\cmd.exe -> x") == r"C:\Windows\cmd.exe -> x"


def test_html_report_is_self_contained_and_escaped(logs: Path, tmp_path: Path):
    out = tmp_path / "r.html"
    report(logs, "--html", "-o", str(out))
    page = out.read_text()
    assert page.startswith("<!DOCTYPE html>")
    assert "<style>" in page and "@media print" in page
    # nothing loaded from elsewhere, nothing executed
    assert not re.search(r"<script|<link|<img|@import|src=|url\(", page, re.IGNORECASE)
    assert HOSTILE not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    for anchor in ("summary", "incidents", "detections", "attack", "limitations"):
        assert f'id="{anchor}"' in page
    assert 'id="INC-20240310-090000"' in page
    assert "(preceding activity)" in page


def test_html_chosen_by_file_suffix(logs: Path, tmp_path: Path):
    out = tmp_path / "r.html"
    report(logs, "-o", str(out))
    assert out.read_text().startswith("<!DOCTYPE html>")


def test_default_output_names(logs: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)
    report(logs)
    report(logs, "--html")
    assert (tmp_path / "report.md").read_text().startswith("# Vigil report")
    assert (tmp_path / "report.html").read_text().startswith("<!DOCTYPE html>")


def test_min_severity_filters_the_report(logs: Path, tmp_path: Path):
    out = tmp_path / "r.md"
    report(logs, "-s", "high", "-o", str(out))
    text = out.read_text()
    detections = text.split("## Detections")[1].split("## ATT&CK")[0]
    assert "password-spraying" in detections
    assert "| event-log-cleared |" not in detections
    assert "Showing high severity and above." in text


def test_long_details_are_cut_in_reports(logs: Path, tmp_path: Path, monkeypatch):
    long_path = "C:\\" + "x" * 400 + "\\cmd.exe /c whoami"
    record = make_record(
        7045,
        channel="System",
        provider="Service Control Manager",
        ServiceName="svc",
        ImagePath=long_path,
    )
    monkeypatch.setattr(reader_mod, "_open", lambda _p: FakeParser([as_item(record, 1)]))
    out = tmp_path / "r.md"
    report(logs, "-o", str(out))
    text = out.read_text()
    assert "x" * 300 not in text
    assert "…" in text
    assert "Details are cut at 240 characters" in text


def test_bad_options_exit_2(logs: Path):
    assert runner.invoke(app, ["report", str(logs), "-s", "urgent"]).exit_code == 2
    assert runner.invoke(app, ["report", str(logs), "--incident-window", "x"]).exit_code == 2
