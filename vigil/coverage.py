"""ATT&CK coverage: which techniques the loaded rules cover, and which of them fired.

Used by the TUI's ATT&CK view and by the reports.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from vigil.models import Detection, Severity, Technique
from vigil.rules import Rule
from vigil.rules.loader import TACTICS


@dataclass(slots=True)
class Cell:
    technique: Technique
    detections: int = 0
    worst: Severity | None = None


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
