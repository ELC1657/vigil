"""Small text helpers shared by the TUI views."""

from __future__ import annotations

from datetime import datetime, timedelta

from rich.text import Text

from vigil.models import Detection, Event, Severity
from vigil.parsing.notable import NOTABLE_EVENTS
from vigil.text import short
from vigil.tui.theme import SEVERITY_ICON, SEVERITY_STYLE


def severity_text(severity: Severity, raised: bool = False) -> Text:
    label = f"{SEVERITY_ICON[severity]} {severity.label}" + (" ↑" if raised else "")
    return Text(label, style=SEVERITY_STYLE[severity])


def stamp(when: datetime | None) -> str:
    return when.strftime("%Y-%m-%d %H:%M:%S") if when else "-"


def last_seen(d: Detection) -> str:
    """Blank for a single moment; time only on the same day; month-day and time otherwise.

    Short on purpose: the detail view shows the full timestamp.
    """
    if d.last_seen - d.first_seen < timedelta(seconds=1):
        return ""
    same_day = d.last_seen.date() == d.first_seen.date()
    return d.last_seen.strftime("%H:%M:%S" if same_day else "%m-%d %H:%M")


def span(delta: timedelta) -> str:
    seconds = int(delta.total_seconds())
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h{seconds % 3600 // 60:02d}m"
    return f"{seconds // 86400}d{seconds % 86400 // 3600:02d}h"


def short_list(items: list[str], limit: int = 2) -> str:
    if len(items) <= limit:
        return ", ".join(items)
    return ", ".join(items[:limit]) + f" +{len(items) - limit}"


def short_host(computer: str) -> str:
    return computer.split(".")[0]


def event_summary(event: Event, width: int = 90) -> str:
    """One line saying what an event is about, for timelines and search results."""
    parts: list[str] = []
    meaning = NOTABLE_EVENTS.get((event.channel, event.event_id))
    if meaning:
        parts.append(meaning)
    if event.subject_user and event.target_user and event.subject_user != event.target_user:
        parts.append(f"{event.subject_user} -> {event.target_user}")
    elif event.subject_user or event.target_user:
        parts.append(f"user {event.subject_user or event.target_user}")
    if event.source_ip and event.source_ip not in ("-", "::1", "127.0.0.1"):
        parts.append(f"from {event.source_ip}")
    if event.command_line:
        parts.append(event.command_line)
    elif event.process:
        parts.append(event.process)
    if not parts:
        parts = [f"{k}={v}" for k, v in list(event.fields.items())[:3] if v and v != "-"]
    return short("; ".join(parts), width)


def channel_short(channel: str) -> str:
    """'Microsoft-Windows-Sysmon/Operational' -> 'Sysmon/Operational'."""
    return channel.removeprefix("Microsoft-Windows-") or "(no channel)"
