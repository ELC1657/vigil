"""The main screen: header, status bar, five tabs and the key footer."""

from __future__ import annotations

from typing import ClassVar

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.screen import Screen
from textual.widgets import Footer, Header, Static, TabbedContent, TabPane

from vigil.models import Severity
from vigil.scan import ScanResult
from vigil.tui.attack import AttackView
from vigil.tui.dashboard import Dashboard
from vigil.tui.detections import DetectionsView
from vigil.tui.format import stamp
from vigil.tui.incidents import IncidentsView
from vigil.tui.search_view import SearchView
from vigil.tui.theme import SEVERITY_STYLE

TABS = ("tab-dashboard", "tab-detections", "tab-incidents", "tab-attack", "tab-search")


class MainScreen(Screen[None]):
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("1", "tab('tab-dashboard')", "Dashboard"),
        Binding("2", "tab('tab-detections')", "Detections"),
        Binding("3", "tab('tab-incidents')", "Incidents"),
        Binding("4", "tab('tab-attack')", "ATT&CK"),
        Binding("5", "tab('tab-search')", "Search"),
        Binding("slash", "search", "Search", show=False),
        Binding("o", "app.open_logs", "Open"),
    ]
    DEFAULT_CSS = """
    MainScreen #status-bar {
        height: 1;
        background: $panel;
        color: $text-muted;
        padding: 0 2;
        border-bottom: solid $surface-lighten-1;
    }
    MainScreen TabbedContent, MainScreen ContentSwitcher { height: 1fr; }
    MainScreen TabPane { padding: 0; height: 100%; }
    """

    def __init__(self, result: ScanResult, source: str) -> None:
        super().__init__()
        self.result = result
        self.source = source

    def compose(self) -> ComposeResult:
        r = self.result
        yield Header(show_clock=True)
        yield Static(self._status(), id="status-bar")
        with TabbedContent(initial="tab-dashboard"):
            with TabPane("1 Dashboard", id="tab-dashboard"):
                yield Dashboard(r, id="dashboard")
            with TabPane(f"2 Detections ({len(r.detections)})", id="tab-detections"):
                yield DetectionsView(r.detections, id="detections")
            with TabPane(f"3 Incidents ({len(r.incidents)})", id="tab-incidents"):
                yield IncidentsView(r.incidents, id="incidents")
            with TabPane("4 ATT&CK", id="tab-attack"):
                yield AttackView(r.rules, r.detections, id="attack")
            with TabPane("5 Search", id="tab-search"):
                yield SearchView(r.events, r.detections, id="search")
        yield Footer()

    def on_mount(self) -> None:
        self.title = "VIGIL"
        self.sub_title = self.source

    def _status(self) -> str:
        r = self.result
        counts = "  ".join(
            f"[{SEVERITY_STYLE[s]}]{sum(1 for d in r.detections if d.severity is s)} {s.label}[/]"
            for s in sorted(Severity, reverse=True)
        )
        return (
            f"{r.stats.files_ok} files  ·  {r.summary.events:,} events  ·  "
            f"{stamp(r.summary.first)} -> {stamp(r.summary.last)} UTC  ·  "
            f"{len(r.detections)} detections ({counts})  ·  {len(r.incidents)} incidents"
        )

    def action_tab(self, tab: str) -> None:
        self.query_one(TabbedContent).active = tab
        self._focus_tab(tab)

    @on(TabbedContent.TabActivated)
    def _activated(self, event: TabbedContent.TabActivated) -> None:
        if event.pane.id:
            self._focus_tab(event.pane.id)

    def _focus_tab(self, tab: str) -> None:
        """Put the keyboard where the tab's work is, so arrows work straight away."""
        targets = {
            # Every tab needs a target: if focus stays on a widget in a hidden tab,
            # Textual moves it back there and the old tab reappears.
            "tab-dashboard": "#dashboard",
            "tab-detections": "#det-table",
            "tab-incidents": "#inc-table",
            "tab-attack": "OptionList",
            "tab-search": "#search-input",
        }
        target = targets.get(tab)
        if target:
            found = self.query(target)
            if found:
                found.first().focus()

    def action_search(self) -> None:
        self.action_tab("tab-search")
        self.query_one(SearchView).focus_input()

    @on(AttackView.TechniqueChosen)
    def _technique(self, message: AttackView.TechniqueChosen) -> None:
        self.query_one(DetectionsView).set_filter(f"tech:{message.technique_id}")
        self.action_tab("tab-detections")
