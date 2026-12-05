"""Full-screen detail views: one detection, or one event from the search."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, ClassVar

from rich.console import Group, RenderableType
from rich.markup import escape
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Footer, Header, Static

from vigil.models import Detection, Event
from vigil.parsing import fetch_raw
from vigil.tui.format import channel_short, last_seen, severity_text, stamp

DETAIL_CSS = """
.detail-body { padding: 0 1; background: $background; }
.section {
    height: 1; background: $panel; color: $primary; text-style: bold; padding: 0 1; margin-top: 1;
}
.section-body { padding: 0 1; height: auto; }
"""


def section(title: str, id: str | None = None) -> Static:
    return Static(title, classes="section", id=id)


def body(content: RenderableType | str, id: str | None = None) -> Static:
    return Static(content, classes="section-body", id=id)


def raw_json(event: Event, raw: dict[str, Any] | None) -> RenderableType:
    if raw is None:
        return Text("Raw record not available (file moved or record unreadable).", style="dim")
    return Syntax(
        json.dumps(raw, indent=2, ensure_ascii=False, default=str),
        "json",
        theme="ansi_dark",
        word_wrap=True,
        background_color="default",
    )


def event_fields(event: Event) -> Table:
    """The normalised fields, then every raw EventData field."""
    table = Table.grid(padding=(0, 2))
    table.add_column(style="bold", no_wrap=True)
    table.add_column(overflow="fold")
    table.add_row("Time", f"{stamp(event.timestamp)} UTC")
    table.add_row("Event", f"{event.event_id}  {channel_short(event.channel)}  ({event.provider})")
    table.add_row("Computer", event.computer)
    table.add_row("Record", f"{event.record_id} in {Path(event.source_file).name}")
    for name in (
        "subject_user",
        "target_user",
        "logon_id",
        "logon_type",
        "source_ip",
        "workstation_name",
        "process",
        "parent_process",
        "command_line",
    ):
        value = event.get(name)
        if value:
            table.add_row(name, escape(value))
    return table


class DetectionScreen(Screen[None]):
    """Everything about one detection. n / p step through its events."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "app.pop_screen", "Back"),
        Binding("n", "step(1)", "Next event"),
        Binding("p", "step(-1)", "Prev event"),
        Binding("g", "scroll_home", "Top", show=False),
        Binding("G", "scroll_end", "Bottom", show=False),
    ]
    DEFAULT_CSS = DETAIL_CSS

    def __init__(self, detection: Detection, event_index: int = 0) -> None:
        super().__init__()
        self.detection = detection
        self.index = min(max(event_index, 0), len(detection.events) - 1)

    def compose(self) -> ComposeResult:
        d, rule = self.detection, self.detection.rule
        yield Header(show_clock=True)
        with VerticalScroll(classes="detail-body", id="scroll"):
            source = f"  sigma {rule.id}" if rule.source == "sigma" else "  " + rule.id
            title = Text.assemble(
                severity_text(d.severity), "  ", (rule.title, "bold"), (source, "dim")
            )
            yield body(title)
            yield section("Summary")
            yield body(self._summary())
            yield section("Why it matched")
            yield body("\n".join(f"• {escape(r)}" for r in d.reasons) or "-")
            yield section("Description")
            yield body(escape(" ".join(rule.description.split())))
            yield section("False positives")
            yield body("\n".join(f"• {escape(fp)}" for fp in rule.false_positives) or "-")
            if rule.meta:
                yield section("Rule")
                yield body(_meta_table(rule.meta))
            if rule.references:
                yield section("References")
                yield body("\n".join(f"• {escape(ref)}" for ref in rule.references))
            yield section("", id="event-header")
            yield body("", id="event-fields")
            yield section("Raw event")
            yield body("", id="raw")
        yield Footer()

    def on_mount(self) -> None:
        self.title = f"VIGIL  >  {self.detection.rule.label}"
        self._show_event()

    def _summary(self) -> Table:
        d = self.detection
        table = Table.grid(padding=(0, 2))
        table.add_column(style="bold", no_wrap=True)
        table.add_column(overflow="fold")
        table.add_row("First seen", f"{stamp(d.first_seen)} UTC")
        if last_seen(d):
            table.add_row("Last seen", f"{stamp(d.last_seen)} UTC")
        table.add_row("Hits / events", f"{d.occurrences} / {len(d.events)}")
        table.add_row("Hosts", ", ".join(d.hosts))
        table.add_row("Accounts", escape(", ".join(d.users)) or "-")
        if d.details:
            table.add_row("Details", escape(d.details))
        for t in d.rule.techniques:
            tactics = f"  [dim]({', '.join(t.tactics)})[/]" if t.tactics else ""
            table.add_row("ATT&CK", f"{t.id} {escape(t.name)}{tactics}")
            table.add_row("", f"[dim]{t.url}[/]")
        if d.also_seen_in:
            table.add_row("Also in", ", ".join(Path(f).name for f in d.also_seen_in))
        return table

    def _show_event(self) -> None:
        event = self.detection.events[self.index]
        total = len(self.detection.events)
        self.query_one("#event-header", Static).update(
            f"Event {self.index + 1} of {total}"
            + ("   [dim]n / p: next / previous[/]" if total > 1 else "")
        )
        self.query_one("#event-fields", Static).update(event_fields(event))
        if event.raw is None:
            self.query_one("#raw", Static).update(Text("reading the record from disk…", "dim"))
            self._load_raw(event)
        else:
            self.query_one("#raw", Static).update(raw_json(event, event.raw))

    @work(thread=True, exclusive=True, group="raw")
    def _load_raw(self, event: Event) -> None:
        raw = _read_raw(event)
        self.app.call_from_thread(self._raw_loaded, event, raw)

    def _raw_loaded(self, event: Event, raw: dict[str, Any] | None) -> None:
        if event is self.detection.events[self.index]:
            self.query_one("#raw", Static).update(raw_json(event, raw))

    def action_step(self, delta: int) -> None:
        total = len(self.detection.events)
        if total > 1:
            self.index = (self.index + delta) % total
            self._show_event()

    def action_scroll_home(self) -> None:
        self.query_one("#scroll", VerticalScroll).scroll_home()

    def action_scroll_end(self) -> None:
        self.query_one("#scroll", VerticalScroll).scroll_end()


class EventScreen(Screen[None]):
    """One event from the search, with its raw record re-read from the file."""

    BINDINGS: ClassVar[list[BindingType]] = [Binding("escape", "app.pop_screen", "Back")]
    DEFAULT_CSS = DETAIL_CSS

    def __init__(self, event: Event, detections: list[Detection]) -> None:
        super().__init__()
        self.event = event
        self.detections = detections  # detections this event is part of

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with VerticalScroll(classes="detail-body"):
            yield body(Text(f"Event {self.event.event_id} on {self.event.computer}", "bold"))
            yield section("Fields")
            yield body(event_fields(self.event))
            yield section("Detections")
            yield body(
                Group(
                    *(
                        Text.assemble(severity_text(d.severity), "  ", d.rule.label)
                        for d in self.detections
                    )
                )
                if self.detections
                else Text("Not part of any detection.", style="dim")
            )
            yield section("Raw event")
            yield body(Text("reading the record from disk…", "dim"), id="raw")
        yield Footer()

    def on_mount(self) -> None:
        self.title = f"VIGIL  >  event {self.event.event_id}"
        if self.event.raw is not None:
            self.query_one("#raw", Static).update(raw_json(self.event, self.event.raw))
        else:
            self._load_raw()

    @work(thread=True, exclusive=True, group="raw")
    def _load_raw(self) -> None:
        raw = _read_raw(self.event)
        self.app.call_from_thread(
            lambda: self.query_one("#raw", Static).update(raw_json(self.event, raw))
        )


def _read_raw(event: Event) -> dict[str, Any] | None:
    """Events not in a detection drop their raw record to save memory; re-read it."""
    if event.raw is not None:
        return event.raw
    if event.record_id is None or not event.source_file:
        return None
    return fetch_raw(Path(event.source_file), [event.record_id]).get(event.record_id)


def _meta_table(meta: tuple[tuple[str, str], ...]) -> Table:
    """Where the rule comes from: for Sigma rules the ID, author, status, logsource."""
    table = Table.grid(padding=(0, 2))
    table.add_column(style="bold", no_wrap=True)
    table.add_column(overflow="fold")
    for name, value in meta:
        table.add_row(name, escape(value))
    return table
