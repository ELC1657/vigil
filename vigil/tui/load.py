"""Load screen: pick a file or folder, parse it in a worker, show what was loaded."""

from __future__ import annotations

import time
from collections.abc import Iterable
from datetime import timedelta
from pathlib import Path
from typing import ClassVar

from rich.table import Table
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import DirectoryTree, Footer, Header, Input, ProgressBar, Static
from textual.worker import Worker, WorkerState, get_current_worker

from vigil.models import Event
from vigil.parsing import FileStats, find_evtx_files
from vigil.rules import Rule
from vigil.scan import ScanResult, run_scan
from vigil.tui.format import stamp

BANNER = r"""
 _    __ ____ ______ ____ __
| |  / //  _// ____//  _// /
| | / / / / / / __  / / / /
| |/ /_/ / / /_/ /_/ / / /___
|___//___/ \____//___//_____/
"""
EVENT_TICK = 5000  # update the event counter every this many events


class ScanCancelled(Exception):
    """Raised inside the worker when the screen is left while parsing."""


class EvtxTree(DirectoryTree):
    """A directory tree that only shows folders and .evtx files, no hidden entries."""

    def filter_paths(self, paths: Iterable[Path]) -> Iterable[Path]:
        return [
            p
            for p in paths
            if not p.name.startswith(".") and (p.is_dir() or p.suffix.lower() == ".evtx")
        ]


class LoadScreen(Screen[ScanResult | None]):
    """Dismissed with the ScanResult once parsing is done and the user continues,
    or with None when opened from the main screen and left with Esc."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("ctrl+r", "scan", "Scan"),
        Binding("enter", "open_dashboard", "Open dashboard", show=False),
        Binding("escape", "back", "Back", show=False),
    ]

    DEFAULT_CSS = """
    LoadScreen { align: center middle; }
    LoadScreen #load-box {
        width: 100;
        max-width: 100%;
        height: auto;
        max-height: 100%;
        border: solid $primary;
        background: $panel;
        padding: 0 2;
    }
    LoadScreen #banner { color: $primary; text-style: bold; width: 100%; text-align: center; }
    LoadScreen #tagline { color: $text-muted; width: 100%; text-align: center; margin-bottom: 1; }
    LoadScreen .panel-header {
        height: 1; background: $surface; color: $primary; text-style: bold; padding: 0 1;
    }
    LoadScreen Input { margin-bottom: 1; }
    LoadScreen EvtxTree { height: 12; background: $background; margin-bottom: 1; }
    LoadScreen #progress-row { height: 1; margin-bottom: 1; }
    LoadScreen ProgressBar { width: 40; }
    LoadScreen #progress-label { width: 1fr; color: $text-muted; padding-left: 1; }
    LoadScreen #summary { height: auto; margin-bottom: 1; }
    LoadScreen #hint { color: $text-muted; height: auto; margin-bottom: 1; }
    """

    def __init__(
        self,
        rules: list[Rule],
        path: Path | None = None,
        incident_window: timedelta | None = None,
        can_cancel: bool = False,
    ) -> None:
        super().__init__()
        self.rules = rules
        self.start_path = path
        self.incident_window = incident_window
        self.can_cancel = can_cancel
        self.result: ScanResult | None = None
        self.scanned_path: Path | None = None
        self._started = 0.0

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Vertical(id="load-box"):
            yield Static(BANNER.strip("\n"), id="banner")
            yield Static("offline Windows attack-log hunter", id="tagline")
            yield Static("○ Logs to scan", classes="panel-header", id="load-header")
            yield Input(
                value=str(self.start_path or ""),
                placeholder="path to an .evtx file or a folder of them, then Enter",
                id="path",
            )
            root = self._tree_root()
            yield EvtxTree(root, id="tree")
            with Horizontal(id="progress-row"):
                yield ProgressBar(total=None, show_eta=False, id="progress")
                yield Static("", id="progress-label")
            yield Static("", id="summary")
            yield Static(
                f"[dim]{len(self.rules)} rules loaded. Pick a file or folder in the tree or "
                "type a path, then Enter.  ? help  q quit[/]",
                id="hint",
            )
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#progress-row").display = False
        if self.start_path is not None and not self.can_cancel:
            self.action_scan()
        else:
            self.query_one("#path", Input).focus()

    def _tree_root(self) -> Path:
        if self.start_path is not None:
            start = self.start_path.expanduser()
            if start.is_dir():
                return start
            if start.parent.is_dir():
                return start.parent
        samples = Path.cwd() / "samples"
        return samples if samples.is_dir() else Path.cwd()

    # ------------------------------------------------------------------ picking

    @on(DirectoryTree.FileSelected)
    def _file_picked(self, event: DirectoryTree.FileSelected) -> None:
        self.query_one("#path", Input).value = str(event.path)
        self.action_scan()

    @on(DirectoryTree.DirectorySelected)
    def _folder_picked(self, event: DirectoryTree.DirectorySelected) -> None:
        self.query_one("#path", Input).value = str(event.path)

    @on(Input.Submitted, "#path")
    def _path_submitted(self) -> None:
        self.action_scan()

    def action_back(self) -> None:
        """Esc: back to the path box; from there, back to the main screen if there is one."""
        path_box = self.query_one("#path", Input)
        if self.focused is not path_box:
            path_box.focus()
        elif self.can_cancel:
            self.workers.cancel_group(self, "scan")
            self.dismiss(None)

    # ------------------------------------------------------------------ scanning

    def action_scan(self) -> None:
        text = self.query_one("#path", Input).value.strip()
        if not text:
            self._fail("Type a path or pick one in the tree first.")
            return
        path = Path(text).expanduser()
        try:
            total = len(find_evtx_files(path))
        except FileNotFoundError:
            self._fail(f"No such file or folder: {path}")
            return
        if total == 0:
            self._fail(f"No .evtx files in {path}")
            return
        self.result = None
        self.scanned_path = path
        self.query_one("#summary", Static).update("")
        self.query_one("#progress-row").display = True
        bar = self.query_one("#progress", ProgressBar)
        bar.update(total=total, progress=0)
        self._set_header("◉", f"Parsing {path}")
        self._started = time.monotonic()
        self._scan(path, total)

    @work(thread=True, exclusive=True, group="scan")
    def _scan(self, path: Path, total: int) -> ScanResult:
        """Runs in a thread: the UI keeps redrawing while files are parsed."""
        worker = get_current_worker()
        seen = 0

        def on_file(file: FileStats, done: int, _total: int) -> None:
            self.app.call_from_thread(self._file_done, file.path.name, done, total, seen)

        def on_event(_event: Event) -> None:
            nonlocal seen
            seen += 1
            if seen % EVENT_TICK == 0:
                if worker.is_cancelled:
                    raise ScanCancelled
                self.app.call_from_thread(self._events_seen, seen)

        kwargs = {} if self.incident_window is None else {"incident_window": self.incident_window}
        return run_scan(
            path, self.rules, progress=on_file, keep_events=True, on_event=on_event, **kwargs
        )

    def _file_done(self, name: str, done: int, total: int, events: int) -> None:
        self.query_one("#progress", ProgressBar).update(progress=done)
        self._progress_text(f"{done}/{total} files  ·  {events:,} events  ·  {name}")

    def _events_seen(self, events: int) -> None:
        self._progress_text(f"{events:,} events")

    def _progress_text(self, text: str) -> None:
        elapsed = time.monotonic() - self._started
        self.query_one("#progress-label", Static).update(f"{text}  ·  {elapsed:.1f}s")

    @on(Worker.StateChanged)
    def _scan_state(self, event: Worker.StateChanged) -> None:
        if event.worker.group != "scan":
            return
        if event.state is WorkerState.SUCCESS:
            result = event.worker.result
            assert isinstance(result, ScanResult)
            self.result = result
            self._show_summary(result)
        elif event.state is WorkerState.ERROR:
            self._fail(f"Scan failed: {event.worker.error}")

    def _show_summary(self, result: ScanResult) -> None:
        elapsed = time.monotonic() - self._started
        stats, summary = result.stats, result.summary
        self._set_header("✓", f"Loaded in {elapsed:.1f}s")
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="bold")
        grid.add_column()
        failed = stats.files_failed
        grid.add_row("Files", f"{stats.files_ok} parsed, {len(failed)} skipped")
        grid.add_row("Events", f"{summary.events:,}" + _bad(stats.bad_records))
        grid.add_row("Time range", f"{stamp(summary.first)}  ->  {stamp(summary.last)} UTC")
        grid.add_row("Hosts", _top(summary.hosts.most_common(4), len(summary.hosts)))
        grid.add_row("Channels", _top(summary.channels.most_common(3), len(summary.channels)))
        grid.add_row(
            "Found",
            f"[bold]{len(result.detections)}[/] detections, "
            f"[bold]{len(result.incidents)}[/] incidents",
        )
        for f in failed[:3]:
            grid.add_row("[yellow]Skipped[/]", f"[yellow]{f.path.name}[/]: [dim]{f.error}[/]")
        self.query_one("#summary", Static).update(grid)
        self.query_one("#hint", Static).update(
            "[bold]Enter[/] open the dashboard   [bold]ctrl+r[/] scan again   "
            "[bold]Esc[/] change path"
        )
        self.set_focus(None)

    def _fail(self, message: str) -> None:
        self._set_header("✗", "Logs to scan")
        self.query_one("#progress-row").display = False
        self.query_one("#summary", Static).update(f"[red]✗ {message}[/]")

    def _set_header(self, icon: str, text: str) -> None:
        self.query_one("#load-header", Static).update(f"{icon} {text}")

    def action_open_dashboard(self) -> None:
        if self.result is not None:
            self.dismiss(self.result)

    def on_unmount(self) -> None:
        self.workers.cancel_group(self, "scan")


def _bad(count: int) -> str:
    return f"  [yellow]({count:,} bad records skipped)[/]" if count else ""


def _top(items: list[tuple[str, int]], total: int) -> str:
    shown = ", ".join(f"{name or '(none)'} [dim]{count:,}[/]" for name, count in items)
    # (none): records whose System section has no Channel, e.g. some converted exports
    return shown + (f"  [dim]+{total - len(items)} more[/]" if total > len(items) else "")
