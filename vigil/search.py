"""A small query language for searching events and filtering detections.

    event_id:4625 user:admin            both must hold (AND)
    event_id:4624,4625                  a comma list means any of them
    host:dc01 -user:svc_backup          a leading "-" negates a term
    cmd:"-enc "                         quote values that contain spaces
    mimikatz                            a bare word searches every field

Values match as case-insensitive substrings, except numbers (event_id,
logon_type, record_id), which must be equal. Keys are Vigil's normalised field
names, a few short aliases (user, host, ip, cmd, ...), or any raw EventData
field name (TargetUserName, GrantedAccess, ...).

The same syntax filters detections in the TUI, with keys for what a detection
has: sev (that severity or above), rule, tech, tactic, host, user, source (builtin or sigma).
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field

from vigil.models import Detection, Event, Severity

EVENT_ALIASES = {
    "id": "event_id",
    "eid": "event_id",
    "event": "event_id",
    "host": "computer",
    "ip": "source_ip",
    "src": "source_ip",
    "cmd": "command_line",
    "parent": "parent_process",
    "file": "source_file",
    "type": "logon_type",
    "session": "logon_id",
}
NUMERIC = frozenset({"event_id", "logon_type", "record_id"})

DETECTION_ALIASES = {
    "severity": "sev",
    "technique": "tech",
    "t": "tech",
    "account": "user",
    "computer": "host",
}
DETECTION_KEYS = frozenset({"sev", "rule", "tech", "tactic", "host", "user", "source"})


@dataclass(frozen=True, slots=True)
class Term:
    key: str | None  # None: free text across all fields
    values: tuple[str, ...]  # lowercased; any of them may match
    negate: bool = False


@dataclass(frozen=True, slots=True)
class Query:
    terms: tuple[Term, ...] = ()
    errors: tuple[str, ...] = field(default=())

    @property
    def empty(self) -> bool:
        return not self.terms

    def matches(self, event: Event) -> bool:
        return all(_event_term(term, event) != term.negate for term in self.terms)

    def matches_detection(self, detection: Detection) -> bool:
        return all(_detection_term(term, detection) != term.negate for term in self.terms)


def parse_query(text: str, aliases: dict[str, str] | None = None) -> Query:
    """Parse a query; problems (bad numbers, unknown severities) are collected, not raised."""
    aliases = EVENT_ALIASES if aliases is None else aliases
    try:
        tokens = shlex.split(text)
    except ValueError:  # an unclosed quote: search for what was typed
        tokens = text.replace('"', "").split()
    terms: list[Term] = []
    errors: list[str] = []
    for token in tokens:
        negate = token.startswith("-") and len(token) > 1
        body = token[1:] if negate else token
        key, sep, value = body.partition(":")
        if not sep or not key:
            terms.append(Term(None, (body.lower(),), negate))
            continue
        key = aliases.get(key.lower(), key)
        values = tuple(v.strip().lower() for v in value.split(",") if v.strip())
        if not values:
            errors.append(f"{token}: no value after ':'")
            continue
        if key in NUMERIC and not all(v.isdigit() for v in values):
            errors.append(f"{token}: {key} must be a number")
            continue
        terms.append(Term(key, values, negate))
    return Query(tuple(terms), tuple(errors))


def parse_detection_filter(text: str) -> Query:
    query = parse_query(text, DETECTION_ALIASES)
    errors = list(query.errors)
    terms: list[Term] = []
    for term in query.terms:
        if term.key is not None and term.key not in DETECTION_KEYS:
            errors.append(
                f"unknown filter {term.key!r} (use sev, rule, tech, tactic, host, user, source)"
            )
            continue
        if term.key == "sev":
            try:
                for value in term.values:
                    Severity.parse(value)
            except ValueError as exc:
                errors.append(str(exc))
                continue
        terms.append(term)
    return Query(tuple(terms), tuple(errors))


# --------------------------------------------------------------------------- events


def _event_term(term: Term, event: Event) -> bool:
    if term.key is None:
        haystack = _haystack(event)
        return any(v in haystack for v in term.values)
    if term.key == "user":
        return any(v in u.lower() for u in event.users for v in term.values)
    value = event.get(term.key)
    if value is None:
        value = _field_ignoring_case(event, term.key)
    if value is None:
        return False
    if term.key in NUMERIC:
        return value in term.values
    lowered = value.lower()
    return any(v in lowered for v in term.values)


def _field_ignoring_case(event: Event, name: str) -> str | None:
    lowered = name.lower()
    for key, value in event.fields.items():
        if key.lower() == lowered:
            return value
    return None


def _haystack(event: Event) -> str:
    parts = [
        str(event.event_id),
        event.channel,
        event.provider,
        event.computer,
        *(v for v in event.fields.values() if v),
        *(
            v
            for v in (
                event.subject_user,
                event.target_user,
                event.source_ip,
                event.process,
                event.parent_process,
                event.command_line,
            )
            if v
        ),
    ]
    return "\n".join(parts).lower()


# --------------------------------------------------------------------------- detections


def _detection_term(term: Term, d: Detection) -> bool:
    if term.key == "sev":
        return any(d.severity >= Severity.parse(v) for v in term.values)
    candidates: list[str]
    if term.key == "rule":
        candidates = [d.rule.id, d.rule.title]
    elif term.key == "source":
        candidates = [d.rule.source]
    elif term.key == "tech":
        candidates = [f"{t.id} {t.name}" for t in d.rule.techniques]
    elif term.key == "tactic":
        candidates = list(d.rule.tactics)
    elif term.key == "host":
        candidates = d.hosts
    elif term.key == "user":
        candidates = d.users
    else:
        candidates = [
            d.rule.id,
            d.rule.title,
            d.rule.source,
            d.details,
            d.severity.label,
            *d.hosts,
            *d.users,
            *(f"{t.id} {t.name}" for t in d.rule.techniques),
            *d.rule.tactics,
        ]
    lowered = [c.lower() for c in candidates]
    return any(v in c for c in lowered for v in term.values)
