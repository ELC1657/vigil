"""The TUI, driven headlessly with Textual's pilot over synthetic events."""

from __future__ import annotations

import asyncio
import io
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest
from rich.console import Console
from rich.text import Text
from textual.pilot import Pilot
from textual.widgets import DataTable, Input, OptionList, Static, TabbedContent

from tests.conftest import FakeParser, as_item, make_record
from vigil.parsing import reader as reader_mod
from vigil.rules import BUILTIN_DIR, load_rules
from vigil.tui import VigilApp
from vigil.tui.detail import DetectionScreen, EventScreen
from vigil.tui.detections import DetectionsView
from vigil.tui.help import HelpScreen
from vigil.tui.load import LoadScreen
from vigil.tui.main import MainScreen

SIZE = (200, 50)


def _records() -> list[dict]:
    """A spray from one IP, a cleared log on the same DC 5 minutes later, and noise."""
    spray = [
        make_record(
            4625,
            seconds=i,
            TargetUserName=f"user{i}",
            IpAddress="10.0.0.66",
            LogonType=3,
            provider="Microsoft-Windows-Security-Auditing",
        )
        for i in range(6)
    ]
    clear = make_record(
        1102,
        seconds=300,
        provider="Microsoft-Windows-Eventlog",
        SubjectUserName="admin",
        SubjectDomainName="CORP",
    )
    noise = [
        make_record(4624, seconds=400 + i, TargetUserName="alice", LogonType=2) for i in range(5)
    ]
    return [as_item(r, n) for n, r in enumerate([*spray, clear, *noise])]


@pytest.fixture
def logs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    (tmp_path / "dc.evtx").write_bytes(b"")
    records = _records()
    monkeypatch.setattr(reader_mod, "_open", lambda _p: FakeParser(records))
    return tmp_path


def run(app: VigilApp, steps: Callable[[VigilApp, Pilot], Awaitable[None]]) -> None:
    async def go() -> None:
        async with app.run_test(size=SIZE) as pilot:
            await steps(app, pilot)

    asyncio.run(go())


def make_app(path: Path | None) -> VigilApp:
    rules, errors = load_rules([BUILTIN_DIR])
    assert not errors
    return VigilApp(rules, path)


async def loaded(app: VigilApp, pilot: Pilot) -> MainScreen:
    """Wait for the worker to finish, then continue to the main screen."""
    for _ in range(200):
        if isinstance(app.screen, LoadScreen) and app.screen.result is not None:
            break
        await pilot.pause(0.02)
    else:
        raise AssertionError("scan did not finish")
    await pilot.press("enter")
    await pilot.pause()
    assert isinstance(app.screen, MainScreen)
    return app.screen


def text(widget: Static) -> str:
    """What a Static shows, as plain text, whether it holds markup or a Rich renderable."""
    content = widget.content
    if isinstance(content, str):
        return Text.from_markup(content).plain
    console = Console(width=SIZE[0], record=True, file=io.StringIO())
    console.print(content)
    return console.export_text()


# --------------------------------------------------------------------------- load screen


def test_load_screen_scans_in_a_worker_and_summarises(logs: Path):
    async def steps(app: VigilApp, pilot: Pilot) -> None:
        for _ in range(200):
            if isinstance(app.screen, LoadScreen) and app.screen.result is not None:
                break
            await pilot.pause(0.02)
        screen = app.screen
        assert isinstance(screen, LoadScreen)
        summary = text(screen.query_one("#summary", Static))
        assert "1 parsed, 0 skipped" in summary
        assert "12" in summary  # events
        assert "2 detections, 1 incidents" in summary

    run(make_app(logs), steps)


def test_load_screen_reports_a_bad_path(tmp_path: Path):
    async def steps(app: VigilApp, pilot: Pilot) -> None:
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, LoadScreen)
        screen.query_one("#path", Input).value = str(tmp_path / "missing")
        await pilot.press("ctrl+r")
        await pilot.pause()
        assert "No such file or folder" in text(screen.query_one("#summary", Static))
        assert isinstance(app.screen, LoadScreen)

    run(make_app(None), steps)


def test_typing_in_the_path_box_does_not_trigger_shortcuts(tmp_path: Path):
    async def steps(app: VigilApp, pilot: Pilot) -> None:
        await pilot.pause()
        await pilot.press(*"qt?")
        assert app.is_running
        assert isinstance(app.screen, LoadScreen)
        assert app.screen.query_one("#path", Input).value == "qt?"

    run(make_app(None), steps)


# --------------------------------------------------------------------------- main screen


def test_dashboard_and_tabs(logs: Path):
    async def steps(app: VigilApp, pilot: Pilot) -> None:
        main = await loaded(app, pilot)
        assert "1 incidents" in text(main.query_one("#status-bar", Static))
        assert text(main.query_one("#tile-high", Static)).startswith("1")
        assert text(main.query_one("#tile-low", Static)).startswith("1")
        tabs = main.query_one(TabbedContent)
        for key, tab in zip("2345", ["detections", "incidents", "attack", "search"], strict=True):
            await pilot.press(key)
            assert tabs.active == f"tab-{tab}"
        await pilot.press("1")  # typed into the search box, which has the focus
        assert tabs.active == "tab-search"
        await pilot.press("escape", "1")  # Esc leaves the box, then 1 switches tab
        assert tabs.active == "tab-dashboard"

    run(make_app(logs), steps)


def test_detections_filter_sort_and_detail(logs: Path):
    async def steps(app: VigilApp, pilot: Pilot) -> None:
        main = await loaded(app, pilot)
        await pilot.press("2")
        table = main.query_one("#det-table", DataTable)
        assert table.row_count == 2
        view = main.query_one(DetectionsView)

        view.set_filter("sev:high")
        await pilot.pause()
        assert table.row_count == 1
        view.set_filter("sev:urgent")
        await pilot.pause()
        assert "unknown severity" in text(main.query_one("#det-status", Static))
        view.set_filter("")
        await pilot.pause()

        table.focus()
        await pilot.press("s")  # sort by severity, highest first
        assert view.sort_key == "sev"
        assert view._ordered[0].rule.id == "password-spraying"

        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, DetectionScreen)
        assert app.screen.detection.rule.id == "password-spraying"
        assert app.screen.index == 0
        await pilot.press("n")
        assert app.screen.index == 1
        await pilot.press("escape")
        assert isinstance(app.screen, MainScreen)

    run(make_app(logs), steps)


def test_incident_timeline_opens_the_detection_at_that_event(logs: Path):
    async def steps(app: VigilApp, pilot: Pilot) -> None:
        main = await loaded(app, pilot)
        await pilot.press("3")
        timeline = main.query_one("#inc-timeline", DataTable)
        assert timeline.row_count == 7  # six failed logons and the log clear, in time order
        assert "linked by" not in text(main.query_one("#inc-title", Static)).lower()
        assert "host DC01" in text(main.query_one("#inc-info", Static))
        await pilot.press("right")
        assert app.focused is timeline
        timeline.move_cursor(row=6)
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, DetectionScreen)
        assert app.screen.detection.rule.id == "event-log-cleared"

    run(make_app(logs), steps)


def test_attack_view_jumps_to_the_techniques_detections(logs: Path):
    async def steps(app: VigilApp, pilot: Pilot) -> None:
        main = await loaded(app, pilot)
        await pilot.press("4")
        columns = {o.id for o in main.query(OptionList)}
        assert {"tactic-credential-access", "tactic-defense-evasion"} <= columns
        credential = main.query_one("#tactic-credential-access", OptionList)
        credential.focus()
        index = next(
            i
            for i in range(credential.option_count)
            if credential.get_option_at_index(i).id == "T1110.003"
        )
        credential.highlighted = index
        await pilot.press("enter")
        await pilot.pause()
        assert main.query_one(TabbedContent).active == "tab-detections"
        assert main.query_one("#det-filter", Input).value == "tech:T1110.003"
        assert main.query_one("#det-table", DataTable).row_count == 1

    run(make_app(logs), steps)


def test_search_covers_events_outside_detections(logs: Path):
    async def steps(app: VigilApp, pilot: Pilot) -> None:
        main = await loaded(app, pilot)
        await pilot.press("slash")
        assert app.focused is main.query_one("#search-input", Input)
        await pilot.press(*"user:alice", "enter")
        for _ in range(100):
            if main.query_one("#search-table", DataTable).row_count:
                break
            await pilot.pause(0.02)
        assert main.query_one("#search-table", DataTable).row_count == 5
        assert "5 of 12 events match" in text(main.query_one("#search-status", Static))
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, EventScreen)
        assert app.screen.event.target_user == "alice"

    run(make_app(logs), steps)


def test_theme_cycle_and_help(logs: Path):
    async def steps(app: VigilApp, pilot: Pilot) -> None:
        await loaded(app, pilot)
        assert app.theme == "matrix"
        await pilot.press("t")
        assert app.theme == "blood"
        await pilot.press("question_mark")
        assert isinstance(app.screen, HelpScreen)
        await pilot.press("escape")
        assert isinstance(app.screen, MainScreen)

    run(make_app(logs), steps)


def test_open_other_logs_can_be_cancelled(logs: Path):
    async def steps(app: VigilApp, pilot: Pilot) -> None:
        main = await loaded(app, pilot)
        await pilot.press("o")
        await pilot.pause()
        assert isinstance(app.screen, LoadScreen)
        await pilot.press("escape")  # leaves the path box empty-handed...
        await pilot.press("escape")  # ...and goes back
        await pilot.pause()
        assert app.screen is main

    run(make_app(logs), steps)
