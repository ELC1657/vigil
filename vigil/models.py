"""Core data model shared by every layer (parsing, engine, incidents, TUI, reports)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from vigil.rules.schema import Rule


class Severity(IntEnum):
    """Ordered, so severities compare and sort naturally (HIGH > MEDIUM)."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            names = ", ".join(s.label for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {names})") from None

    @property
    def label(self) -> str:
        return self.name.lower()


# Event is compared by identity (eq=False): two records are never "the same event"
# just because their fields match, and identity makes Events hashable for sets.
@dataclass(slots=True, eq=False)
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


@dataclass(slots=True, frozen=True)
class Technique:
    """A MITRE ATT&CK technique, with the tactic(s) it serves."""

    id: str  # "T1558.003"
    name: str  # "Steal or Forge Kerberos Tickets: Kerberoasting"
    tactics: tuple[str, ...]  # ("credential-access",)

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"


@dataclass(slots=True, eq=False)
class Detection:
    """One rule firing: the rule, the event(s) that triggered it and why.

    A single-event rule produces one Detection per matching event. A threshold
    rule produces one Detection per burst, holding every event in that burst.
    """

    rule: Rule
    events: list[Event]
    reasons: list[str] = field(default_factory=list)  # human-readable "why it matched"
    group: dict[str, str] = field(default_factory=dict)  # threshold group key, e.g. source_ip
    details: str = ""  # key evidence in one line, from the rule's details template
    also_seen_in: list[str] = field(default_factory=list)  # other files with the same events
    # How many separate hits of this rule were grouped into this row: repeats on the
    # same host for the same accounts, more than the merge window apart.
    occurrences: int = 1

    @property
    def severity(self) -> Severity:
        return self.rule.severity

    @property
    def first_seen(self) -> datetime:
        return min(e.timestamp for e in self.events)

    @property
    def last_seen(self) -> datetime:
        return max(e.timestamp for e in self.events)

    @property
    def hosts(self) -> list[str]:
        return sorted({e.computer for e in self.events if e.computer})

    @property
    def users(self) -> list[str]:
        seen: dict[str, str] = {}
        for event in self.events:
            for user in event.users:
                seen.setdefault(user.lower(), user)
        return sorted(seen.values(), key=str.lower)


@dataclass(slots=True, eq=False)
class Incident:
    """Related detections, grouped because they share a host, account, IP or logon
    session close together in time. See vigil/incidents/ for how they are built."""

    id: str
    detections: list[Detection]
    severity: Severity
    severity_reason: str
    tactics: list[str]  # primary tactics counted for severity, in order of appearance
    links: list[str]  # why the detections were grouped, e.g. "host DC1 (3 links)"
    # Detections of covers_tracks rules (log clears) that come before everything
    # else in the incident: linked, but not counted toward the severity raise.
    preceding: list[Detection] = field(default_factory=list)

    def precedes(self, detection: Detection) -> bool:
        return any(p is detection for p in self.preceding)

    @property
    def first_seen(self) -> datetime:
        return min(d.first_seen for d in self.detections)

    @property
    def last_seen(self) -> datetime:
        return max(d.last_seen for d in self.detections)

    @property
    def hosts(self) -> list[str]:
        return sorted({h for d in self.detections for h in d.hosts}, key=str.lower)

    @property
    def users(self) -> list[str]:
        seen: dict[str, str] = {}
        for detection in self.detections:
            for user in detection.users:
                seen.setdefault(user.lower(), user)
        return sorted(seen.values(), key=str.lower)

    @property
    def techniques(self) -> list[Technique]:
        seen: dict[str, Technique] = {}
        for detection in self.detections:
            for technique in detection.rule.techniques:
                seen.setdefault(technique.id, technique)
        return list(seen.values())

    @property
    def event_count(self) -> int:
        return sum(len(d.events) for d in self.detections)
