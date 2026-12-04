"""Field conditions and how they are evaluated against an Event.

A rule's ``match`` block is a set of conditions that must ALL hold (AND).
A condition whose value is a list holds if ANY value matches (OR, "in list").
``exclude`` blocks remove events: if any exclude block fully matches, the
event does not match the rule (this is how "not" is expressed).

All comparisons are case-insensitive, because Windows treats account names,
paths and hex values case-insensitively ("KRBTGT" == "krbtgt", "0X17" == "0x17").
A field that is missing from the event never matches, except ``|exists: false``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum

from vigil.models import Event


class Op(StrEnum):
    EQUALS = "equals"
    CONTAINS = "contains"
    STARTSWITH = "startswith"
    ENDSWITH = "endswith"
    REGEX = "re"
    EXISTS = "exists"


@dataclass(slots=True, frozen=True)
class Condition:
    field: str
    op: Op
    values: tuple[str, ...]  # casefolded, except for REGEX (kept as written)
    patterns: tuple[re.Pattern[str], ...] = ()  # compiled, REGEX only
    written: tuple[str, ...] = ()  # values as the rule author wrote them, for display

    def test(self, event: Event) -> tuple[bool, str | None]:
        """(matched, the event's value). The value feeds the "why it matched" text."""
        value = event.get(self.field)
        if self.op is Op.EXISTS:
            wanted = self.values[0] == "true"
            return (value is not None) == wanted, value
        if value is None:
            return False, None
        folded = value.casefold()
        match self.op:
            case Op.EQUALS:
                hit = folded in self.values
            case Op.CONTAINS:
                hit = any(v in folded for v in self.values)
            case Op.STARTSWITH:
                hit = folded.startswith(self.values)
            case Op.ENDSWITH:
                hit = folded.endswith(self.values)
            case Op.REGEX:
                hit = any(p.search(value) for p in self.patterns)
        return hit, value

    def describe(self) -> str:
        """The condition as written, e.g. "ServiceName endswith $"."""
        if self.op is Op.EQUALS:
            return f"{self.field} = {self.shown_values}"
        return f"{self.field} {self.op.value} {self.shown_values}"

    @property
    def shown_values(self) -> str:
        shown = self.written or self.values
        return shown[0] if len(shown) == 1 else "[" + ", ".join(shown) + "]"


@dataclass(slots=True, frozen=True)
class Block:
    """Conditions joined by AND."""

    conditions: tuple[Condition, ...]

    def test(self, event: Event) -> list[str] | None:
        """Explanations for each condition if all match, else None."""
        reasons: list[str] = []
        for condition in self.conditions:
            hit, value = condition.test(event)
            if not hit:
                return None
            reasons.append(_explain(condition, value))
        return reasons

    def event_ids(self) -> frozenset[int] | None:
        """Event IDs this block is limited to, if it has an ``event_id`` equals condition.

        The engine uses this to only offer each event to the rules that can match it.
        """
        for condition in self.conditions:
            if condition.field == "event_id" and condition.op is Op.EQUALS:
                return frozenset(int(v) for v in condition.values)
        return None


@dataclass(slots=True, frozen=True)
class Selector:
    """A ``match`` block plus optional ``exclude`` blocks."""

    match: Block
    exclude: tuple[Block, ...] = field(default=())

    def test(self, event: Event) -> list[str] | None:
        reasons = self.match.test(event)
        if reasons is None:
            return None
        for block in self.exclude:
            if block.test(event) is not None:
                return None
        return reasons


def _explain(condition: Condition, value: str | None) -> str:
    if condition.op is Op.EXISTS:
        return f"{condition.field} {'is present' if value is not None else 'is absent'}"
    if condition.op is Op.EQUALS:
        return f"{condition.field} = {_short(value)}"
    # e.g. "ScriptBlockText contains [iex, downloadstring]: IEX (New-Object Net.WebClient)..."
    return f"{condition.describe()}: {_short(value)}"


def _short(value: str | None, limit: int = 120) -> str:
    if value is None:
        return "-"
    flat = " ".join(value.split())
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."
