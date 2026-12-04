"""Core data model shared by every layer (parsing, engine, incidents, TUI, reports)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class Event:
    """One Windows event record, normalised into a channel-independent shape.

    The normalised attributes give every log source a common vocabulary, so that
    search, incident grouping and the UI can say "user" or "source_ip" without
    caring whether the record came from Security, Sysmon or PowerShell.

    Anything not covered by a normalised attribute is in ``fields`` (the flattened
    EventData/UserData), which is what most detection rules match on.

    ``raw`` (the full parsed record) is normally ``None`` to keep memory down on
    large log sets. It is kept for events that match a detection; any other event
    can be re-read from ``source_file`` by ``record_id`` (see parsing.reader.fetch_raw).
    """

    # --- envelope: the System section, present on every record ---
    timestamp: datetime  # tz-aware UTC
    channel: str
    provider: str
    event_id: int
    record_id: int | None
    computer: str
    source_file: str = ""

    # --- normalised fields: None when this event type does not carry them ---
    subject_user: str | None = None  # who acted (SubjectUserName, Sysmon User)
    subject_domain: str | None = None
    target_user: str | None = None  # who it was done to (TargetUserName)
    target_domain: str | None = None
    logon_id: str | None = None  # TargetLogonId, else SubjectLogonId / LogonId; lowercase hex
    logon_type: int | None = None
    logon_process: str | None = None
    source_ip: str | None = None
    workstation_name: str | None = None
    process: str | None = None
    parent_process: str | None = None
    command_line: str | None = None

    # --- everything else ---
    fields: dict[str, str] = field(default_factory=dict)
    raw: dict[str, Any] | None = None

    @property
    def users(self) -> tuple[str, ...]:
        """Every account named on the event (subject and target), for search and grouping."""
        return tuple(u for u in (self.subject_user, self.target_user) if u)

    def get(self, name: str) -> str | None:
        """Look up a value by normalised attribute name or by raw EventData field name.

        Normalised names win, so ``get("target_user")`` and ``get("TargetUserName")``
        both work. Values come back as strings, which is what rule conditions compare.
        """
        if name in _NORMALISED:
            value = getattr(self, name)
            return None if value is None else str(value)
        return self.fields.get(name)


_NORMALISED = frozenset(
    {
        "channel",
        "provider",
        "event_id",
        "record_id",
        "computer",
        "source_file",
        "subject_user",
        "subject_domain",
        "target_user",
        "target_domain",
        "logon_id",
        "logon_type",
        "logon_process",
        "source_ip",
        "workstation_name",
        "process",
        "parent_process",
        "command_line",
    }
)
