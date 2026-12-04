"""ATT&CK view: one column per tactic the loaded rules cover, techniques underneath.

Techniques that fired are shown in their highest detection severity, with a
count; techniques the rules cover but that did not fire are dimmed, so the view
doubles as a coverage map. Enter on a technique filters the Detections tab to it.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import ClassVar

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical
from textual.message import Message
from textual.widgets import OptionList, Static
from textual.widgets.option_list import Option

from vigil.models import Detection, Severity, Technique
from vigil.rules import Rule
from vigil.rules.loader import TACTICS
from vigil.tui.theme import SEVERITY_COLOUR, SEVERITY_ICON


@dataclass(slots=True)
class Cell:
    technique: Technique
    detections: int = 0
    worst: Severity | None = None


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
    AttackView .tactic {
        width: 1fr; min-width: 20; height: 100%; border-right: solid $surface-lighten-1;
    }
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
        with Horizontal(id="tactics"):
            for tactic, cells in self.columns.items():
                fired = sum(1 for c in cells if c.detections)
                with Vertical(classes="tactic"):
                    yield Static(
                        f"{tactic.replace('-', ' ').title()}  [dim]{fired}/{len(cells)}[/]",
                        classes="panel-header",
                    )
                    yield OptionList(*(_option(c) for c in cells), id=f"tactic-{tactic}")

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


def build_matrix(rules: list[Rule], detections: list[Detection]) -> dict[str, list[Cell]]:
    """tactic -> cells, tactics in kill-chain order, fired techniques first."""
    cells: dict[str, dict[str, Cell]] = defaultdict(dict)
    for rule in rules:
        for technique in rule.techniques:
            for tactic in technique.tactics:
                cells[tactic].setdefault(technique.id, Cell(technique))
    for detection in detections:
        for technique in detection.rule.techniques:
            for tactic in technique.tactics:
                cell = cells[tactic].setdefault(technique.id, Cell(technique))
                cell.detections += 1
                if cell.worst is None or detection.severity > cell.worst:
                    cell.worst = detection.severity
    return {
        tactic: sorted(cells[tactic].values(), key=lambda c: (-c.detections, c.technique.id))
        for tactic in TACTICS
        if tactic in cells
    }


def _option(cell: Cell) -> Option:
    """Severity marker in colour, the ID and count, then the name on its own line."""
    t = cell.technique
    if cell.detections and cell.worst is not None:
        prompt = Text.assemble(
            (f"{SEVERITY_ICON[cell.worst]} ", SEVERITY_COLOUR[cell.worst]),
            (t.id, "bold"),
            f"  ({cell.detections})\n",
            t.name,
            "\n",
        )
    else:
        prompt = Text.assemble(("· ", "dim"), (t.id, "dim"), "\n", (t.name, "dim"), "\n")
    return Option(prompt, id=t.id)
