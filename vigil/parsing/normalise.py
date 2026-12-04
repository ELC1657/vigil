"""Turn one parsed EVTX record (the JSON produced by the `evtx` package) into an Event.

The JSON mirrors the event XML:

    {"Event": {"System": {...envelope...},
               "EventData": {"Name": value, ...}       # most events
               # or "UserData": {"<Wrapper>": {...}}   # e.g. 1102 LogFileCleared
    }}

This module is pure (no I/O), so it is tested directly against JSON fixtures.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from vigil.models import Event

# Values Windows writes when a field is "empty". Normalised fields store None instead.
_EMPTY = frozenset({"", "-", "null", "n/a"})

# Normalised attribute -> EventData names to try, in order. The first non-empty one wins.
# Security uses one naming scheme, Sysmon another; this table is where they meet.
_FIELD_MAP: dict[str, tuple[str, ...]] = {
    "source_ip": ("IpAddress", "SourceIp", "SourceAddress", "ClientAddress"),
    "workstation_name": ("WorkstationName", "Workstation"),
    "logon_process": ("LogonProcessName",),
    # 4688 NewProcessName, Sysmon 1/3/... Image, Sysmon 10 SourceImage, 4624 ProcessName
    "process": ("NewProcessName", "Image", "SourceImage", "ProcessName"),
    "parent_process": ("ParentProcessName", "ParentImage"),
    "command_line": ("CommandLine", "ProcessCommandLine"),
}

# TargetLogonId is the session a logon *created* (4624) and the one later actions in
# that session report as SubjectLogonId, so it is preferred. Sysmon calls it LogonId.
_LOGON_ID_KEYS = ("TargetLogonId", "SubjectLogonId", "LogonId")
_NO_SESSION = frozenset({"0x0", "0"})


class NormaliseError(ValueError):
    """The record is missing envelope data every event must have."""


def normalise(record: dict[str, Any], source_file: str = "", keep_raw: bool = False) -> Event:
    """Build an Event from one parsed record. Raises NormaliseError on unusable input."""
    try:
        event = record["Event"]
        system = event["System"]
    except (KeyError, TypeError) as exc:
        raise NormaliseError("record has no Event/System section") from exc

    fields = _flatten_payload(event)
    _add_envelope_extras(system, fields)

    subject_user, subject_domain = _account(fields, "SubjectUserName", "SubjectDomainName")
    if subject_user is None:
        # Sysmon has no Subject* fields, just User = "DOMAIN\\user" (SourceUser on event 10).
        subject_user, subject_domain = split_account(fields.get("User") or fields.get("SourceUser"))
    if fields.get("MemberSid") is not None or fields.get("MemberName") is not None:
        # Group membership changes (4728, 4732, 4756, ...): TargetUserName is the
        # *group*; the account the change is about is the member.
        target_user, target_domain = _member(fields), None
    else:
        target_user, target_domain = _account(fields, "TargetUserName", "TargetDomainName")
        if target_user is None:
            target_user, target_domain = split_account(fields.get("TargetUser"))

    mapped = {name: _first(fields, keys) for name, keys in _FIELD_MAP.items()}

    return Event(
        timestamp=_timestamp(system),
        channel=str(system.get("Channel") or ""),
        provider=_provider(system),
        event_id=_event_id(system),
        record_id=_int_or_none(system.get("EventRecordID")),
        computer=str(system.get("Computer") or ""),
        source_file=source_file,
        subject_user=subject_user,
        subject_domain=subject_domain,
        target_user=target_user,
        target_domain=target_domain,
        logon_id=_logon_id(fields),
        logon_type=_int_or_none(fields.get("LogonType")),
        logon_process=mapped["logon_process"],
        source_ip=_ip(mapped["source_ip"]),
        workstation_name=mapped["workstation_name"],
        process=mapped["process"],
        parent_process=mapped["parent_process"],
        command_line=mapped["command_line"],
        fields=fields,
        raw=record if keep_raw else None,
    )


# --------------------------------------------------------------------------- envelope


def _timestamp(system: dict[str, Any]) -> datetime:
    try:
        text = system["TimeCreated"]["#attributes"]["SystemTime"]
        # Python 3.11+ parses "Z" and truncates 7-digit Windows fractions itself.
        ts = datetime.fromisoformat(text)
    except (KeyError, TypeError, ValueError) as exc:
        raise NormaliseError("record has no valid TimeCreated/SystemTime") from exc
    return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)


def _event_id(system: dict[str, Any]) -> int:
    # Plain int, or {"#text": 7045, "#attributes": {"Qualifiers": 16384}} for classic providers.
    raw = system.get("EventID")
    if isinstance(raw, dict):
        raw = raw.get("#text")
    value = _int_or_none(raw)
    if value is None:
        raise NormaliseError(f"record has no valid EventID: {raw!r}")
    return value


def _provider(system: dict[str, Any]) -> str:
    provider = system.get("Provider")
    if isinstance(provider, dict):
        attrs = provider.get("#attributes") or {}
        return str(attrs.get("Name") or attrs.get("EventSourceName") or "")
    return ""


def _add_envelope_extras(system: dict[str, Any], fields: dict[str, str]) -> None:
    # The SID of the account the event was logged under (System/Security/@UserID).
    # It is the only identity on PowerShell 4104 records.
    security = system.get("Security")
    if isinstance(security, dict):
        sid = (security.get("#attributes") or {}).get("UserID")
        if sid:
            fields.setdefault("UserID", str(sid))


# --------------------------------------------------------------------------- payload


def _flatten_payload(event: dict[str, Any]) -> dict[str, str]:
    """Flatten EventData / UserData into {field name: string value}."""
    fields: dict[str, str] = {}

    event_data = event.get("EventData")
    if isinstance(event_data, dict):
        for key, value in event_data.items():
            if key == "#attributes":
                continue
            if key == "Data":
                _unnamed_data(value, fields)
            else:
                _put(fields, key, value)
    elif isinstance(event_data, str):
        fields["Data"] = event_data

    user_data = event.get("UserData")
    if isinstance(user_data, dict):
        # UserData has one wrapper element named after the event (e.g. LogFileCleared).
        for wrapper in user_data.values():
            if isinstance(wrapper, dict):
                _walk(wrapper, fields)

    return fields


def _unnamed_data(value: Any, fields: dict[str, str]) -> None:
    # Classic events with positional <Data> elements: {"#text": [...]} or a bare value.
    if isinstance(value, dict):
        value = value.get("#text")
    if isinstance(value, list):
        for i, item in enumerate(value):
            _put(fields, f"Data_{i}", item)
    else:
        _put(fields, "Data", value)


def _walk(node: dict[str, Any], fields: dict[str, str]) -> None:
    for key, value in node.items():
        if key == "#attributes":
            continue
        if isinstance(value, dict):
            _walk(value, fields)
        else:
            _put(fields, key, value)


def _put(fields: dict[str, str], key: str, value: Any) -> None:
    if value is None or key in fields:
        return
    if isinstance(value, list):
        fields[key] = "\n".join(str(v) for v in value)
    else:
        fields[key] = str(value)


# --------------------------------------------------------------------------- helpers


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return None if value.lower() in _EMPTY else value


def _first(fields: dict[str, str], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = _clean(fields.get(key))
        if value is not None:
            return value
    return None


def _account(
    fields: dict[str, str], user_key: str, domain_key: str
) -> tuple[str | None, str | None]:
    user = _clean(fields.get(user_key))
    domain = _clean(fields.get(domain_key))
    if user is None:
        return None, domain
    split_user, split_domain = split_account(user)
    return split_user, domain or split_domain


# Accounts whose SID alone tells you who they are. Local groups often log
# MemberName as "-", so this is the only way to name e.g. Guest being made admin.
_WELL_KNOWN_SIDS = {
    "S-1-5-18": "SYSTEM",
    "S-1-5-19": "LOCAL SERVICE",
    "S-1-5-20": "NETWORK SERVICE",
}
_WELL_KNOWN_RIDS = {"500": "Administrator", "501": "Guest", "502": "krbtgt"}


def _member(fields: dict[str, str]) -> str | None:
    """Name of the member in a group change: CN from MemberName, else a well-known SID."""
    name = _clean(fields.get("MemberName"))
    if name is not None:
        if name.upper().startswith("CN="):
            # "CN=bob smith,OU=Staff,DC=corp,DC=local" -> "bob smith" (\, is an escaped comma)
            return name[3:].replace("\\,", "\x00").split(",")[0].replace("\x00", ",")
        return split_account(name)[0]
    return sid_name(fields.get("MemberSid"))


def sid_name(sid: str | None) -> str | None:
    """Readable name for a well-known SID, or None."""
    sid = _clean(sid)
    if sid is None:
        return None
    if sid in _WELL_KNOWN_SIDS:
        return _WELL_KNOWN_SIDS[sid]
    if sid.startswith("S-1-5-21-"):
        return _WELL_KNOWN_RIDS.get(sid.rsplit("-", 1)[-1])
    return None


def split_account(value: str | None) -> tuple[str | None, str | None]:
    """Split "DOMAIN\\user" or "user@domain" into (user, domain).

    Security logs put user and domain in separate fields; Sysmon joins them
    ("IEWIN7\\IEUser") and Kerberos events sometimes use a UPN. Splitting them
    means the same account looks the same in every log.
    """
    value = _clean(value)
    if value is None:
        return None, None
    if "\\" in value:
        domain, _, user = value.rpartition("\\")
        return _clean(user), _clean(domain)
    if "@" in value:
        user, _, domain = value.partition("@")
        return _clean(user), _clean(domain)
    return value, None


def _logon_id(fields: dict[str, str]) -> str | None:
    for key in _LOGON_ID_KEYS:
        value = _clean(fields.get(key))
        if value is not None and value.lower() not in _NO_SESSION:
            return value.lower()
    return None


def _ip(value: str | None) -> str | None:
    if value is None:
        return None
    # IPv4 addresses seen over an IPv6 socket: "::ffff:10.0.0.5" -> "10.0.0.5"
    if value.lower().startswith("::ffff:") and "." in value:
        return value[7:]
    return value


def _int_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip()
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None
