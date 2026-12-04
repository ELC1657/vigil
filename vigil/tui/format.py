"""Small text helpers shared by the TUI views."""

from __future__ import annotations

from datetime import timedelta

from rich.text import Text

from vigil.models import Detection, Severity
from vigil.text import channel_short, event_summary, span, stamp
from vigil.tui.theme import SEVERITY_ICON, SEVERITY_STYLE


def severity_text(severity: Severity, raised: bool = False) -> Text:
    label = f"{SEVERITY_ICON[severity]} {severity.label}" + (" ↑" if raised else "")
    return Text(label, style=SEVERITY_STYLE[severity])


def last_seen(d: Detection) -> str:
    """Blank for a single moment; time only on the same day; month-day and time otherwise.

    Short on purpose: the detail view shows the full timestamp.
    """
    if d.last_seen - d.first_seen < timedelta(seconds=1):
        return ""
    same_day = d.last_seen.date() == d.first_seen.date()
    return d.last_seen.strftime("%H:%M:%S" if same_day else "%m-%d %H:%M")


def short_list(items: list[str], limit: int = 2) -> str:
    if len(items) <= limit:
        return ", ".join(items)
    return ", ".join(items[:limit]) + f" +{len(items) - limit}"


def short_host(computer: str) -> str:
    return computer.split(".")[0]


__all__ = [
    "channel_short",
    "event_summary",
    "span",
    "stamp",
]  # shared with the reports, live in vigil.text
