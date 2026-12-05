"""Text helpers for tables and reports. The JSON output always keeps the full text."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from vigil.models import Event
from vigil.parsing.notable import NOTABLE_EVENTS

if TYPE_CHECKING:
    from vigil.rules.schema import Rule

# A Windows file or registry path with at least three components, without spaces.
_PATH = re.compile(r"\\*[^\s\\\"'=]*(?:\\[^\s\\\"'=]+){2,}")


def shorten_paths(text: str) -> str:
    r"""Keep the last two components of long paths.

    C:\Windows\System32\cmd.exe becomes …\System32\cmd.exe.

    The end of a path is what identifies it (the program, the Run value name),
    so that is the part worth keeping when space is short.
    """

    def keep_tail(match: re.Match[str]) -> str:
        parts = match.group(0).split("\\")
        return "…\\" + "\\".join(parts[-2:]) if len(parts) > 3 else match.group(0)

    return _PATH.sub(keep_tail, text)


def clip(text: str, width: int) -> str:
    """One line, cut to ``width`` characters; paths are kept whole (for reports)."""
    flat = " ".join(text.split())
    return flat if len(flat) <= width else flat[: width - 1] + "…"


def rule_count(rules: Iterable[Rule]) -> str:
    """ "16 rules", or "16 built-in and 2,406 Sigma rules" when Sigma rules are loaded."""
    sources = Counter(rule.source for rule in rules)
    native, sigma = sources["builtin"], sources["sigma"]
    if not sigma:
        return f"{native:,} rules"
    if not native:
        return f"{sigma:,} Sigma rules"
    return f"{native:,} built-in and {sigma:,} Sigma rules"


def short(text: str, width: int = 70) -> str:
    """One line, paths shortened, cut to ``width`` characters."""
    flat = shorten_paths(" ".join(text.split()))
    return flat if len(flat) <= width else flat[: width - 1] + "…"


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


def stamp(when: datetime | None) -> str:
    return when.strftime("%Y-%m-%d %H:%M:%S") if when else "-"


def span(delta: timedelta) -> str:
    seconds = int(delta.total_seconds())
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h{seconds % 3600 // 60:02d}m"
    return f"{seconds // 86400}d{seconds % 86400 // 3600:02d}h"
