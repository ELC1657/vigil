"""Search across every loaded event (not only detections), e.g. event_id:4625 user:admin."""

from __future__ import annotations

import time
from typing import Any, ClassVar

from rich.markup import escape
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Vertical
from textual.widgets import DataTable, Input, Static
from textual.worker import get_current_worker

from vigil.models import Detection, Event
from vigil.search import parse_query
from vigil.tui.detail import EventScreen
from vigil.tui.format import channel_short, event_summary, short_host, stamp

MAX_ROWS = 1000  # rows put in the table; the count above it is always the full one
CHECK_EVERY = 20_000  # events between checks for a newer search


class SearchView(Vertical):
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "focus_table", "Results", show=False)
    ]
    DEFAULT_CSS = """
    SearchView #search-status { height: 1; padding: 0 1; color: $text-muted; background: $panel; }
    SearchView DataTable { height: 1fr; }
    """

    def __init__(
        self, events: list[Event], detections: list[Detection], id: str | None = None
    ) -> None:
        super().__init__(id=id)
        self.events = events
        self.results: list[Event] = []
        self._in_detections = detections_by_event(detections)

    def compose(self) -> ComposeResult:
        yield Input(
            placeholder="search all events: event_id:4625 user:admin host:dc01 ip:10.0 "
            'cmd:"-enc" -user:system mimikatz   (Enter to search)',
            id="search-input",
        )
        yield Static(
            f"{len(self.events):,} events loaded.  Keys: event_id (id), user, host, ip, channel, "
            "provider, process, parent, cmd, logon_type, logon_id, file, or any raw field name.",
            id="search-status",
        )
        table: DataTable[Any] = DataTable(id="search-table", cursor_type="row", zebra_stripes=True)
        table.add_columns("Time (UTC)", "ID", "Channel", "Host", "", "What happened")
        yield table

    @on(Input.Submitted, "#search-input")
    def _submitted(self, event: Input.Submitted) -> None:
        query = parse_query(event.value)
        if query.errors:
            self._status(f"[yellow]{escape('; '.join(query.errors))}[/]")
            return
        if query.empty:
            self._status("Type a query first, e.g. event_id:4625")
            return
        self._status("searching…")
        self._search(event.value)

    @work(thread=True, exclusive=True, group="search")
    def _search(self, text: str) -> None:
        """A thread, so a search over millions of events never blocks the UI."""
        worker = get_current_worker()
        query = parse_query(text)
        started = time.monotonic()
        found: list[Event] = []
        for n, event in enumerate(self.events):
            if n % CHECK_EVERY == 0 and worker.is_cancelled:
                return
            if query.matches(event):
                found.append(event)
        elapsed = time.monotonic() - started
        self.app.call_from_thread(self._show, text, found, elapsed)

    def _show(self, text: str, found: list[Event], elapsed: float) -> None:
        self.results = found
        table = self.query_one(DataTable)
        table.clear()
        for index, event in enumerate(found[:MAX_ROWS]):
            flagged = "[bold red]●[/]" if id(event) in self._in_detections else ""
            table.add_row(
                stamp(event.timestamp),
                str(event.event_id),
                channel_short(event.channel),
                short_host(event.computer),
                flagged,
                escape(event_summary(event)),
                key=str(index),
            )
        more = f", showing the first {MAX_ROWS:,}" if len(found) > MAX_ROWS else ""
        self._status(
            f"{len(found):,} of {len(self.events):,} events match [bold]{escape(text)}[/]{more}"
            f"  ({elapsed:.2f}s)   [dim][bold red]●[/] = part of a detection · Enter detail[/]"
        )
        if found:
            table.focus()

    def _status(self, text: str) -> None:
        self.query_one("#search-status", Static).update(text)

    @on(DataTable.RowSelected, "#search-table")
    def _open(self, event: DataTable.RowSelected) -> None:
        chosen = self.results[int(str(event.row_key.value))]
        self.app.push_screen(EventScreen(chosen, self._in_detections.get(id(chosen), [])))

    def action_focus_table(self) -> None:
        self.query_one(DataTable).focus()

    def focus_input(self) -> None:
        self.query_one("#search-input", Input).focus()


def detections_by_event(detections: list[Detection]) -> dict[int, list[Detection]]:
    """id(event) -> the detections that event is part of."""
    found: dict[int, list[Detection]] = {}
    for detection in detections:
        for event in detection.events:
            found.setdefault(id(event), []).append(detection)
    return found
