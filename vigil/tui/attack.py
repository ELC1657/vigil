"""ATT&CK view: one column per tactic the loaded rules cover, techniques underneath.

Techniques that fired are shown in their highest detection severity, with a
count; techniques the rules cover but that did not fire are dimmed, so the view
doubles as a coverage map. Enter on a technique filters the Detections tab to it.
"""

from __future__ import annotations

from typing import ClassVar

from rich.text import Text
from textual import events, on
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import HorizontalScroll, Vertical
from textual.message import Message
from textual.widgets import OptionList, Static
from textual.widgets.option_list import Option

from vigil.coverage import Cell, build_matrix
from vigil.models import Detection
from vigil.rules import Rule
from vigil.tui.theme import SEVERITY_COLOUR, SEVERITY_ICON

MIN_COLUMN = 24


class AttackView(Vertical):
    class TechniqueChosen(Message):
        def __init__(self, technique_id: str) -> None:
            super().__init__()
            self.technique_id = technique_id

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("left", "move(-1)", "Prev tactic", show=False),
        Binding("right", "move(1)", "Next tactic", show=False),
    ]
    DEFAULT_CSS = """
    AttackView #attack-note { height: 1; padding: 0 1; color: $text-muted; background: $panel; }
    AttackView #tactics { height: 1fr; }
    AttackView .tactic { width: 24; height: 100%; border-right: solid $surface-lighten-1; }
    AttackView .tactic:last-of-type { border-right: none; }
    AttackView OptionList { height: 1fr; border: none; background: $background; padding: 0; }
    AttackView OptionList:focus { border: none; background: $surface; }
    """

    def __init__(
        self, rules: list[Rule], detections: list[Detection], id: str | None = None
    ) -> None:
        super().__init__(id=id)
        self.columns = build_matrix(rules, detections)

    def compose(self) -> ComposeResult:
        cells = [c for column in self.columns.values() for c in column]
        seen = len({c.technique.id for c in cells if c.detections})
        covered = len({c.technique.id for c in cells})
        yield Static(
            f"{seen} of the {covered} techniques the loaded rules cover were seen   "
            "[dim]←/→ tactic · ↑/↓ technique · Enter show its detections · "
            "dim = covered, not seen[/]",
            id="attack-note",
        )
        with HorizontalScroll(id="tactics"):
            for tactic, cells in self.columns.items():
                fired = sum(1 for c in cells if c.detections)
                with Vertical(classes="tactic"):
                    yield Static(
                        f"{tactic.replace('-', ' ').title()}  [dim]{fired}/{len(cells)}[/]",
                        classes="panel-header",
                    )
                    yield OptionList(*(_option(c) for c in cells), id=f"tactic-{tactic}")

    def on_resize(self, event: events.Resize) -> None:
        """Share the width between the tactics; scroll sideways when they do not fit
        (with Sigma rules loaded all 14 tactics can be present)."""
        columns = list(self.query(".tactic"))
        if columns:
            width = max(MIN_COLUMN, event.size.width // len(columns))
            for column in columns:
                column.styles.width = width

    def action_move(self, delta: int) -> None:
        lists = list(self.query(OptionList))
        if not lists:
            return
        focused = self.app.focused
        position = lists.index(focused) if focused in lists else -1
        target = lists[(position + delta) % len(lists)]
        target.focus()
        target.scroll_visible()

    @on(OptionList.OptionSelected)
    def _chosen(self, event: OptionList.OptionSelected) -> None:
        if event.option.id:
            self.post_message(self.TechniqueChosen(event.option.id))


def _option(cell: Cell) -> Option:
    """Severity marker in colour, the ID and count, then the name on its own line.

    Sigma tags carry only technique IDs; a name is shown when Vigil knows it."""
    t = cell.technique
    if cell.detections and cell.worst is not None:
        prompt = Text.assemble(
            (f"{SEVERITY_ICON[cell.worst]} ", SEVERITY_COLOUR[cell.worst]),
            (t.id, "bold"),
            f"  ({cell.detections})\n",
            (t.name + "\n") if t.name else "",
        )
    else:
        name = (t.name + "\n", "dim") if t.name else ""
        prompt = Text.assemble(("· ", "dim"), (t.id, "dim"), "\n", name)
    return Option(prompt, id=t.id)
