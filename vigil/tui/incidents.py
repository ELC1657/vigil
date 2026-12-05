"""Incidents: the list on the left, the selected incident's event timeline on the right."""

from __future__ import annotations

from typing import Any, ClassVar

from rich.markup import escape
from rich.table import Table
from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical
from textual.widgets import DataTable, Static

from vigil.incidents import ESCALATE_AT, story
from vigil.models import Incident
from vigil.text import short
from vigil.tui.detail import DetectionScreen
from vigil.tui.detections import RULE_WIDTH
from vigil.tui.format import event_summary, severity_text, short_host, short_list, span

MAX_EVENTS_PER_DETECTION = 50  # a 500-account spray would drown the rest of the story


class IncidentsView(Horizontal):
    BINDINGS: ClassVar[list[BindingType]] = [
        # priority: the tables would otherwise use the arrows to scroll sideways
        Binding("left", "focus_list", "Incidents", show=False, priority=True),
        Binding("right", "focus_timeline", "Timeline", show=False, priority=True),
    ]
    DEFAULT_CSS = """
    IncidentsView #inc-left { width: 62; border-right: solid $surface-lighten-1; }
    IncidentsView #inc-right { width: 1fr; }
    IncidentsView #inc-info { height: auto; padding: 0 1; background: $background; }
    IncidentsView DataTable { height: 1fr; }
    IncidentsView #inc-empty { padding: 1 2; color: $text-muted; }
    """

    def __init__(self, incidents: list[Incident], id: str | None = None) -> None:
        super().__init__(id=id)
        self.incidents = incidents
        self.current: Incident | None = None
        # timeline row key -> (detection index in the incident, event index in the detection)
        self._rows: dict[str, tuple[int, int]] = {}

    def compose(self) -> ComposeResult:
        if not self.incidents:
            yield Static(
                "No incidents. An incident needs at least two different rules whose detections "
                "share a host, account, source IP or logon session close together in time; a "
                "single rule firing repeatedly is one grouped row in the Detections tab.",
                id="inc-empty",
            )
            return
        with Vertical(id="inc-left"):
            yield Static(f"Incidents ({len(self.incidents)})", classes="panel-header")
            table: DataTable[Any] = DataTable(id="inc-table", cursor_type="row")
            # the ID is the first-seen time (INC-YYYYMMDD-HHMMSS), so no separate column
            table.add_columns("ID", "Severity", "Span", "Hosts")
            yield table
        with Vertical(id="inc-right"):
            yield Static("", classes="panel-header", id="inc-title")
            yield Static("", id="inc-info")
            timeline: DataTable[Any] = DataTable(
                id="inc-timeline", cursor_type="row", zebra_stripes=True
            )
            timeline.add_columns("Time (UTC)", "Severity", "Rule", "ID", "Host", "What happened")
            yield timeline

    def on_mount(self) -> None:
        if not self.incidents:
            return
        table = self.query_one("#inc-table", DataTable)
        for index, incident in enumerate(self.incidents):
            raised = incident.severity > max(d.severity for d in incident.detections)
            table.add_row(
                incident.id,
                severity_text(incident.severity, raised=raised),
                span(incident.last_seen - incident.first_seen),
                short_list([short_host(h) for h in incident.hosts], 1),
                key=str(index),
            )
        self.show(self.incidents[0])

    @on(DataTable.RowHighlighted, "#inc-table")
    def _highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value is not None:
            self.show(self.incidents[int(event.row_key.value)])

    @on(DataTable.RowSelected, "#inc-table")
    def _selected(self) -> None:
        self.action_focus_timeline()

    def show(self, incident: Incident) -> None:
        if incident is self.current:
            return
        self.current = incident
        self.query_one("#inc-title", Static).update(
            f"{incident.id}  ·  {len(incident.detections)} detections  ·  "
            f"{incident.event_count} events  ·  {span(incident.last_seen - incident.first_seen)}"
        )
        self.query_one("#inc-info", Static).update(self._info(incident))
        timeline = self.query_one("#inc-timeline", DataTable)
        timeline.clear()
        self._rows.clear()
        rows: list[tuple[Any, ...]] = []
        for di, detection in enumerate(incident.detections):
            events = sorted(enumerate(detection.events), key=lambda pair: pair[1].timestamp)
            for ei, event in events[:MAX_EVENTS_PER_DETECTION]:
                rows.append((event.timestamp, di, ei, detection, event))
            hidden = len(events) - MAX_EVENTS_PER_DETECTION
            if hidden > 0:
                last = events[-1][1]
                rows.append((last.timestamp, di, -hidden, detection, None))
        rows.sort(key=lambda r: (r[0], r[1]))
        for n, (when, di, ei, detection, event) in enumerate(rows):
            key = f"r{n}"
            self._rows[key] = (di, max(ei, 0))
            if event is None:
                what = Text(f"… {-ei} more events of this detection (Enter to see all)", "dim")
                timeline.add_row(
                    "", "", short(detection.rule.label, RULE_WIDTH), "", "", what, key=key
                )
                continue
            what = escape(event_summary(event))
            if incident.precedes(detection):
                what = f"[dim](preceding activity)[/] {what}"
            timeline.add_row(
                when.strftime("%Y-%m-%d %H:%M:%S"),
                severity_text(detection.severity),
                Text(
                    short(detection.rule.label, RULE_WIDTH),
                    style="dim" if incident.precedes(detection) else "bold",
                ),
                str(event.event_id),
                short_host(event.computer),
                what,
                key=key,
            )

    def _info(self, incident: Incident) -> Table:
        table = Table.grid(padding=(0, 2))
        table.add_column(style="bold", no_wrap=True)
        table.add_column(overflow="fold")
        table.add_row("Severity", escape(incident.severity_reason))
        tactics = " -> ".join(incident.tactics) or "-"
        note = (
            f"  [dim](raised at {ESCALATE_AT}+)[/]" if len(incident.tactics) >= ESCALATE_AT else ""
        )
        table.add_row("Tactics", f"{escape(tactics)}{note}")
        table.add_row("Hosts", ", ".join(incident.hosts))
        table.add_row("Accounts", escape(", ".join(incident.users)) or "-")
        table.add_row("Story", escape(story(incident)))
        table.add_row("Linked by", escape(", ".join(incident.links)))
        return table

    @on(DataTable.RowSelected, "#inc-timeline")
    def _open_event(self, event: DataTable.RowSelected) -> None:
        if self.current is None:
            return
        di, ei = self._rows[str(event.row_key.value)]
        self.app.push_screen(DetectionScreen(self.current.detections[di], ei))

    def action_focus_list(self) -> None:
        if self.incidents:
            self.query_one("#inc-table", DataTable).focus()

    def action_focus_timeline(self) -> None:
        if self.incidents:
            self.query_one("#inc-timeline", DataTable).focus()
