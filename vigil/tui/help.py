"""Keybinding reference overlay: ?, Esc or q closes it."""

from __future__ import annotations

from typing import ClassVar

from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.widgets import Static

HELP = """\
 [bold]VIGIL — KEYBINDINGS[/bold]
 ─────────────────────────────────────────────────────

 [dim]Tabs[/dim]
   [bold cyan]1-5[/bold cyan]    Dashboard / Detections / Incidents / ATT&CK / Search
   [bold cyan]o[/bold cyan]      Open other logs

 [dim]Detections[/dim]
   [bold cyan]Enter[/bold cyan]  Detail: description, why it matched, raw event, FP notes
   [bold cyan]f[/bold cyan]      Filter   sev:high rule:lsass host:pc04 tech:T1003
   [bold cyan]s / r[/bold cyan]  Cycle sort column / reverse it (or click a header)

 [dim]Incidents[/dim]
   [bold cyan]↑ ↓[/bold cyan]    Pick an incident, its timeline updates on the right
   [bold cyan]← →[/bold cyan]    Move between the list and the timeline
   [bold cyan]Enter[/bold cyan]  On a timeline row: open that detection at that event

 [dim]ATT&CK[/dim]
   [bold cyan]← →[/bold cyan]    Move between tactics
   [bold cyan]Enter[/bold cyan]  Show the detections for a technique

 [dim]Search[/dim]
   [bold cyan]/[/bold cyan]      Search all events   event_id:4625 user:admin -host:dc01
   [bold cyan]Enter[/bold cyan]  On a result: fields and raw record

 [dim]Detail screens[/dim]
   [bold cyan]n / p[/bold cyan]  Next / previous event of the detection
   [bold cyan]Esc[/bold cyan]    Back

 [dim]General[/dim]
   [bold cyan]t[/bold cyan]      Cycle theme
   [bold cyan]?[/bold cyan]      This help screen
   [bold cyan]q[/bold cyan]      Quit

 [dim]In a text box, Esc returns to the table below it.[/dim]
 [dim]Press Esc / q / ? to close.[/dim]"""


class HelpScreen(ModalScreen[None]):
    DEFAULT_CSS = """
    HelpScreen { align: center middle; }
    HelpScreen Vertical {
        width: 64;
        height: auto;
        background: $panel;
        border: solid $primary;
        padding: 1 2;
    }
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "dismiss", show=False),
        Binding("q", "dismiss", show=False),
        Binding("question_mark", "dismiss", show=False),
    ]

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static(HELP, markup=True)
