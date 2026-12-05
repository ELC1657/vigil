"""Detections table: filter with the query syntax, sort by any column, Enter for detail."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, ClassVar

from rich.markup import escape
from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Vertical
from textual.widgets import DataTable, Input, Static

from vigil.models import Detection
from vigil.search import parse_detection_filter
from vigil.text import short
from vigil.tui.detail import DetectionScreen
from vigil.tui.format import last_seen, severity_text, short_host, short_list, stamp

# column key -> (label, sort key)
COLUMNS: dict[str, tuple[str, Callable[[Detection], Any]]] = {
    "first": ("First seen (UTC)", lambda d: d.first_seen),
    "last": ("Last seen", lambda d: d.last_seen),
    "sev": ("Severity", lambda d: (d.severity, d.first_seen)),
    "rule": ("Rule", lambda d: d.rule.label.casefold()),
    "attack": ("ATT&CK", lambda d: d.rule.techniques[0].id if d.rule.techniques else ""),
    "host": ("Host", lambda d: ",".join(d.hosts).lower()),
    "accounts": ("Accounts", lambda d: ",".join(d.users).lower()),
    "hits": ("Hits", lambda d: (d.occurrences, len(d.events))),
    "details": ("Details", lambda d: d.details.lower()),
}
SORT_CYCLE = ("first", "sev", "rule", "attack", "host", "hits")
DETAILS_WIDTH = 50
RULE_WIDTH = 44  # Sigma titles can be long; the detail view has the full title


class DetectionsView(Vertical):
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("s", "cycle_sort", "Sort"),
        Binding("r", "reverse_sort", "Reverse"),
        Binding("f", "focus_filter", "Filter"),
        Binding("escape", "focus_table", "Table", show=False),
    ]
    DEFAULT_CSS = """
    DetectionsView Input { margin: 0 0; }
    DetectionsView #det-status { height: 1; padding: 0 1; color: $text-muted; background: $panel; }
    DetectionsView DataTable { height: 1fr; }
    """

    def __init__(self, detections: list[Detection], id: str | None = None) -> None:
        super().__init__(id=id)
        self.detections = detections
        self.shown: list[Detection] = list(detections)
        self._ordered: list[Detection] = []
        self.sort_key = "first"
        self.reverse = False
        self.problem = ""

    def compose(self) -> ComposeResult:
        yield Input(
            placeholder="filter: sev:high rule:lsass host:pc04 tech:T1003 tactic:persistence "
            "user:admin -host:dc01 free text   (Enter to apply, Esc to the table)",
            id="det-filter",
        )
        yield Static(id="det-status")
        table: DataTable[Any] = DataTable(id="det-table", cursor_type="row", zebra_stripes=True)
        for key, (label, _) in COLUMNS.items():
            table.add_column(label, key=key)
        yield table

    def on_mount(self) -> None:
        self.refresh_rows()

    # ------------------------------------------------------------------ filtering

    def set_filter(self, text: str) -> None:
        self.query_one("#det-filter", Input).value = text
        self.apply_filter(text)

    @on(Input.Changed, "#det-filter")
    def _filter_changed(self, event: Input.Changed) -> None:
        self.apply_filter(event.value)

    @on(Input.Submitted, "#det-filter")
    def _filter_submitted(self) -> None:
        self.query_one(DataTable).focus()

    def apply_filter(self, text: str) -> None:
        query = parse_detection_filter(text)
        self.problem = "; ".join(query.errors)
        self.shown = [d for d in self.detections if query.matches_detection(d)]
        self.refresh_rows()

    def action_focus_filter(self) -> None:
        self.query_one("#det-filter", Input).focus()

    def action_focus_table(self) -> None:
        self.query_one(DataTable).focus()

    # ------------------------------------------------------------------ sorting

    @on(DataTable.HeaderSelected)
    def _header_clicked(self, event: DataTable.HeaderSelected) -> None:
        key = str(event.column_key.value)
        if key == self.sort_key:
            self.reverse = not self.reverse
        else:
            self.sort_key, self.reverse = key, key in ("sev", "hits")
        self.refresh_rows()

    def action_cycle_sort(self) -> None:
        position = SORT_CYCLE.index(self.sort_key) if self.sort_key in SORT_CYCLE else -1
        self.sort_key = SORT_CYCLE[(position + 1) % len(SORT_CYCLE)]
        self.reverse = self.sort_key in ("sev", "hits")  # biggest first
        self.refresh_rows()

    def action_reverse_sort(self) -> None:
        self.reverse = not self.reverse
        self.refresh_rows()

    # ------------------------------------------------------------------ table

    def refresh_rows(self) -> None:
        table = self.query_one(DataTable)
        table.clear()
        ordered = sorted(self.shown, key=COLUMNS[self.sort_key][1], reverse=self.reverse)
        for index, d in enumerate(ordered):
            table.add_row(
                stamp(d.first_seen),
                last_seen(d),
                severity_text(d.severity),
                Text(short(d.rule.label, RULE_WIDTH), style="bold"),
                short_list([t.id for t in d.rule.techniques], 1),
                short_list([short_host(h) for h in d.hosts]),
                escape(short_list(d.users)),
                str(d.occurrences),
                escape(short(d.details, DETAILS_WIDTH)),
                key=str(index),
            )
        self._ordered = ordered
        arrow = "↓" if self.reverse else "↑"
        status = (
            f"{len(self.shown)} of {len(self.detections)} detections   "
            f"sorted by {COLUMNS[self.sort_key][0].lower()} {arrow}   "
            "[dim]Enter detail · s sort · r reverse · f filter · click a header to sort[/]"
        )
        if self.problem:
            status = f"[yellow]{escape(self.problem)}[/]   " + status
        self.query_one("#det-status", Static).update(status)

    @on(DataTable.RowSelected, "#det-table")
    def _open(self, event: DataTable.RowSelected) -> None:
        detection = self._ordered[int(str(event.row_key.value))]
        self.app.push_screen(DetectionScreen(detection))
