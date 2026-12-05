"""Load Sigma rules (https://github.com/SigmaHQ/sigma) and run them on Vigil's engine.

A Sigma rule becomes an ordinary single-event Vigil ``Rule`` with ``source="sigma"``.
Its selector is a ``SigmaSelector``: the rule's logsource decides which events it
sees, and its detection (selections plus condition) is compiled once into small
functions that are evaluated for each of those events.

What is supported:

* logsource ``product: windows`` with the services and categories in
  ``SERVICES`` and ``CATEGORIES``. ``process_creation`` covers both Sysmon 1 and
  Security 4688, with the Sysmon field names mapped to their 4688 names.
* selections as a map (AND), a list of maps (OR) or a list of keywords; values
  as a single value or a list (OR, or AND with ``|all``); ``null``; the
  wildcards ``*`` and ``?`` with backslash escaping.
* modifiers ``contains``, ``startswith``, ``endswith``, ``all``, ``windash``,
  ``cased``, ``exists``, ``re`` (with ``i``, ``m``, ``s``) and ``cidr``.
* conditions with ``and``, ``or``, ``not``, parentheses, ``1 of x*``,
  ``all of x*``, ``1 of them`` and ``all of them``.

Anything else (correlation rules, aggregations, ``timeframe``, other modifiers or
logsources) raises ``SigmaUnsupported``: the rule is skipped and reported, never
run half-understood. ``load_sigma`` never raises for a bad rule file.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
import threading
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

import yaml

from vigil.models import Event, Severity, Technique
from vigil.rules.loader import TACTICS
from vigil.rules.schema import Rule, SingleLogic

try:
    _YAML_LOADER: type[yaml.SafeLoader] = yaml.CSafeLoader  # about 8x faster
except AttributeError:  # PyYAML built without libyaml
    _YAML_LOADER = yaml.SafeLoader

# --------------------------------------------------------------------------- logsources

SYSMON = "microsoft-windows-sysmon/operational"
SECURITY = "security"
POWERSHELL = "microsoft-windows-powershell/operational"
POWERSHELL_CLASSIC = "windows powershell"

# Sigma uses the Sysmon names for process creation. Security 4688 names the same
# things differently, and its "ProcessId" is the *parent*: map, do not fall back.
PROCESS_CREATION_4688: Mapping[str, str] = {
    "Image": "NewProcessName",
    "ParentImage": "ParentProcessName",
    "ProcessId": "NewProcessId",
    "ParentProcessId": "ProcessId",
    "User": "SubjectUserName",
    "LogonId": "SubjectLogonId",
}


@dataclass(slots=True, frozen=True)
class Branch:
    """One place a logsource's events are logged: a channel, optionally narrowed."""

    channel: str  # casefolded
    event_ids: frozenset[int] | None = None
    field_map: Mapping[str, str] | None = None
    event_types: frozenset[str] | None = None  # Sysmon registry EventType, casefolded

    def accepts(self, channel: str, event: Event, ctx: _Context) -> bool:
        if channel != self.channel:
            return False
        if self.event_ids is not None and event.event_id not in self.event_ids:
            return False
        if self.event_types is None:
            return True
        if ctx.field_map is not None:
            ctx.use(None)
        return ctx.folded("EventType") in self.event_types


def _sysmon(*ids: int, types: Iterable[str] = ()) -> Branch:
    return Branch(SYSMON, frozenset(ids), event_types=frozenset(types) or None)


CATEGORIES: dict[str, tuple[Branch, ...]] = {
    "process_creation": (
        _sysmon(1),
        Branch(SECURITY, frozenset({4688}), PROCESS_CREATION_4688),
    ),
    "process_termination": (_sysmon(5),),
    "process_access": (_sysmon(10),),
    "process_tampering": (_sysmon(25),),
    "create_remote_thread": (_sysmon(8),),
    "raw_access_thread": (_sysmon(9),),
    "image_load": (_sysmon(7),),
    "driver_load": (_sysmon(6),),
    "network_connection": (_sysmon(3),),
    "dns_query": (_sysmon(22),),
    "pipe_created": (_sysmon(17, 18),),
    "wmi_event": (_sysmon(19, 20, 21),),
    "registry_event": (_sysmon(12, 13, 14),),
    "registry_add": (_sysmon(12, types=["createkey"]),),
    "registry_delete": (_sysmon(12, types=["deletekey", "deletevalue"]),),
    "registry_set": (_sysmon(13),),
    "registry_rename": (_sysmon(14),),
    "file_event": (_sysmon(11),),
    "file_change": (_sysmon(2),),
    "file_delete": (_sysmon(23, 26),),
    "file_executable_detected": (_sysmon(29),),
    "create_stream_hash": (_sysmon(15),),
    "clipboard_capture": (_sysmon(24),),
    "sysmon_status": (_sysmon(4, 16),),
    "sysmon_error": (_sysmon(255),),
    "ps_script": (Branch(POWERSHELL, frozenset({4104})),),
    "ps_module": (Branch(POWERSHELL, frozenset({4103})),),
    "ps_classic_start": (Branch(POWERSHELL_CLASSIC, frozenset({400})),),
    "ps_classic_provider_start": (Branch(POWERSHELL_CLASSIC, frozenset({600})),),
    "ps_classic_script": (Branch(POWERSHELL_CLASSIC, frozenset({800})),),
}

# Sigma service -> the event log channel(s) it means.
SERVICES: dict[str, tuple[str, ...]] = {
    "security": ("Security",),
    "system": ("System",),
    "application": ("Application",),
    "sysmon": ("Microsoft-Windows-Sysmon/Operational",),
    "powershell": ("Microsoft-Windows-PowerShell/Operational",),
    "powershell-classic": ("Windows PowerShell",),
    "taskscheduler": ("Microsoft-Windows-TaskScheduler/Operational",),
    "wmi": ("Microsoft-Windows-WMI-Activity/Operational",),
    "windefend": ("Microsoft-Windows-Windows Defender/Operational",),
    "codeintegrity-operational": ("Microsoft-Windows-CodeIntegrity/Operational",),
    "firewall-as": ("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",),
    "bits-client": ("Microsoft-Windows-Bits-Client/Operational",),
    "dns-server": ("DNS Server",),
    "dns-client": ("Microsoft-Windows-DNS Client Events/Operational",),
    "driver-framework": ("Microsoft-Windows-DriverFrameworks-UserMode/Operational",),
    "ntlm": ("Microsoft-Windows-NTLM/Operational",),
    "msexchange-management": ("MSExchange Management",),
    "applocker": (
        "Microsoft-Windows-AppLocker/EXE and DLL",
        "Microsoft-Windows-AppLocker/MSI and Script",
        "Microsoft-Windows-AppLocker/Packaged app-Deployment",
        "Microsoft-Windows-AppLocker/Packaged app-Execution",
    ),
    "appxdeployment-server": ("Microsoft-Windows-AppXDeploymentServer/Operational",),
    "appxpackaging-om": ("Microsoft-Windows-AppxPackaging/Operational",),
    "appmodel-runtime": ("Microsoft-Windows-AppModel-Runtime/Admin",),
    "security-mitigations": (
        "Microsoft-Windows-Security-Mitigations/Kernel Mode",
        "Microsoft-Windows-Security-Mitigations/User Mode",
    ),
    "terminalservices-localsessionmanager": (
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    ),
    "smbclient-security": ("Microsoft-Windows-SmbClient/Security",),
    "smbserver-connectivity": ("Microsoft-Windows-SMBServer/Connectivity",),
    "lsa-server": ("Microsoft-Windows-LSA/Operational",),
    "capi2": ("Microsoft-Windows-CAPI2/Operational",),
    "certificateservicesclient-lifecycle-system": (
        "Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational",
    ),
    "diagnosis-scripted": ("Microsoft-Windows-Diagnosis-Scripted/Operational",),
    "shell-core": ("Microsoft-Windows-Shell-Core/Operational",),
    "openssh": ("OpenSSH/Operational",),
    "microsoft-servicebus-client": ("Microsoft-ServiceBus-Client",),
    "iis-configuration": ("Microsoft-IIS-Configuration/Operational",),
    "printservice-admin": ("Microsoft-Windows-PrintService/Admin",),
    "printservice-operational": ("Microsoft-Windows-PrintService/Operational",),
}

# The Details column for each category: the key evidence, in Sysmon names with the
# 4688 name as fallback. Services have no fixed shape; their rules get a template
# built from the fields they match on.
CATEGORY_DETAILS = {
    "process_creation": (
        "{CommandLine|Image|NewProcessName} (parent {ParentImage|ParentProcessName})"
    ),
    "process_access": "{SourceImage} -> {TargetImage} (access {GrantedAccess})",
    "create_remote_thread": "{SourceImage} -> {TargetImage}",
    "image_load": "{Image} loaded {ImageLoaded}",
    "driver_load": "{ImageLoaded}",
    "network_connection": "{Image} -> {DestinationIp}:{DestinationPort}",
    "dns_query": "{Image}: {QueryName}",
    "pipe_created": "{Image}: {PipeName}",
    "file_event": "{Image}: {TargetFilename}",
    "file_change": "{Image}: {TargetFilename}",
    "file_delete": "{Image}: {TargetFilename}",
    "create_stream_hash": "{Image}: {TargetFilename}",
    "registry_event": '{Image}: {TargetObject} {Details|""}',
    "registry_add": "{Image}: {TargetObject}",
    "registry_delete": "{Image}: {TargetObject}",
    "registry_set": "{Image}: {TargetObject} = {Details}",
    "registry_rename": "{Image}: {TargetObject} -> {NewName}",
    "ps_script": "{ScriptBlockText}",
    "ps_module": "{Payload|ContextInfo}",
}

# Envelope values Sigma rules refer to by their XML names.
_ENVELOPE: dict[str, Callable[[Event], str]] = {
    "EventID": lambda e: str(e.event_id),
    "Channel": lambda e: e.channel,
    "Provider_Name": lambda e: e.provider,
    "Computer": lambda e: e.computer,
    "ComputerName": lambda e: e.computer,
}

LEVELS = {
    "informational": Severity.LOW,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

# Sigma rule statuses, most mature first. Only DEFAULT_STATUSES are loaded unless
# asked otherwise: experimental rules are new and often noisy, and deprecated and
# unsupported ones are kept in SigmaHQ for reference only.
STATUSES = ("stable", "test", "experimental", "deprecated", "unsupported")
DEFAULT_STATUSES = frozenset({"stable", "test"})


def parse_statuses(text: str) -> frozenset[str]:
    """``"stable,test"`` -> a status set. Raises ValueError for an unknown status."""
    chosen = {part.strip().lower() for part in text.split(",") if part.strip()}
    unknown = sorted(chosen - set(STATUSES))
    if unknown:
        raise ValueError(
            f"unknown Sigma status {', '.join(unknown)} (choose from {', '.join(STATUSES)})"
        )
    if not chosen:
        raise ValueError(f"no Sigma status given (choose from {', '.join(STATUSES)})")
    return frozenset(chosen)


# Sigma has no "covers tracks" flag. Rules tagged with these techniques get Vigil's
# covers_tracks behaviour, like the built-in event-log-cleared rule: in an incident
# they count only when they come after the other activity (see incidents/grouping.py).
# Clear Windows Event Logs: T1070.001 in older ATT&CK releases, T1685.005 (under
# defense-impairment) in the newer ones SigmaHQ now uses.
COVERS_TRACKS_TECHNIQUES = frozenset({"T1070.001", "T1685.005"})

# --------------------------------------------------------------------------- results


class SigmaUnsupported(ValueError):
    """The rule uses something Vigil cannot run. ``reason`` groups similar rules."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


@dataclass(slots=True, frozen=True)
class SkippedRule:
    path: Path
    reason: str  # short and shared by similar rules, e.g. "modifier |base64offset"
    detail: str = ""
    title: str = ""


@dataclass(slots=True)
class SigmaLoad:
    rules: list[Rule] = field(default_factory=list)
    skipped: list[SkippedRule] = field(default_factory=list)
    files: int = 0

    def reasons(self) -> list[tuple[str, int]]:
        """Skip reasons, most common first."""
        return Counter(s.reason for s in self.skipped).most_common()


# --------------------------------------------------------------------------- per-event context


_MISSING = object()


class _Context:
    """One event as Sigma rules see it, with values and casefolded values looked up once.

    The engine offers each event to every rule before moving on, so one context is
    reused across all Sigma rules for that event (see ``_context``). Values are
    cached per field map: a 4688 event reads "Image" as NewProcessName for
    process_creation rules, but as plain "Image" (absent) for Security service rules.
    """

    __slots__ = ("_cache", "_fold", "_vals", "channel", "event", "field_map")

    def __init__(self, event: Event) -> None:
        self.event = event
        self.channel = event.channel.casefold()
        self._cache: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}
        self.use(None)

    def use(self, field_map: Mapping[str, str] | None) -> None:
        self.field_map = field_map
        pair = self._cache.get(id(field_map))
        if pair is None:
            pair = self._cache[id(field_map)] = ({}, {})
        self._vals, self._fold = pair

    def value(self, name: str) -> str | None:
        value = self._vals.get(name, _MISSING)
        if value is _MISSING:
            value = self._vals[name] = self._lookup(name)
        return value  # type: ignore[no-any-return]

    def folded(self, name: str) -> str | None:
        folded = self._fold.get(name, _MISSING)
        if folded is _MISSING:
            value = self.value(name)
            folded = self._fold[name] = None if value is None else value.casefold()
        return folded  # type: ignore[no-any-return]

    def _lookup(self, name: str) -> str | None:
        fields = self.event.fields
        if self.field_map is not None:
            name = self.field_map.get(name, name)
        value = fields.get(name)
        if value is not None:
            return value
        envelope = _ENVELOPE.get(name)
        if envelope is not None:
            return envelope(self.event)
        if name == "Data":  # classic PowerShell logs its text as unnamed Data items
            parts = [fields[k] for k in sorted(fields) if k.startswith("Data_")]
            return "\n".join(parts) if parts else None
        return None

    def all_folded(self) -> list[str]:
        """Every field value, casefolded, for keyword searches."""
        values = self._fold.get("\x00all")
        if values is None:
            values = self._fold["\x00all"] = [v.casefold() for v in self.event.fields.values()]
        return values  # type: ignore[no-any-return]


_local = threading.local()


def _context(event: Event) -> _Context:
    ctx: _Context | None = getattr(_local, "ctx", None)
    if ctx is None or ctx.event is not event:
        ctx = _Context(event)
        _local.ctx = ctx
    return ctx


# --------------------------------------------------------------------------- values

_STAR = object()  # Sigma "*"
_ONE = object()  # Sigma "?"
_WINDASH = re.compile(r"(?<!\w)[-/](?=\w)")  # a flag's leading dash or slash
_DASHES = "[-/" + chr(0x2013) + chr(0x2014) + chr(0x2015) + "]"  # -, /, en/em dash, bar

_MODIFIERS = {
    "contains",
    "startswith",
    "endswith",
    "all",
    "windash",
    "cased",
    "exists",
    "re",
    "i",
    "m",
    "s",
    "cidr",
}

ValueTest = Callable[[str, str], bool]  # (value as logged, casefolded) -> matched
Check = Callable[["_Context"], bool]

# A compiled value: ("eq" | "startswith" | "endswith" | "contains", casefolded literal),
# or ("test", ValueTest) for anything else. Plain literals are kept apart so a list of
# them is checked in one C-level call (a set lookup, str.endswith(tuple), one regex).
Matcher = tuple[str, Any]


def _tokens(text: str) -> list[Any]:
    """Split a Sigma string into literal text and wildcards. A backslash escapes
    ``*``, ``?`` and itself; before anything else it is a literal backslash."""
    tokens: list[Any] = []
    literal: list[str] = []
    i = 0
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            literal.append(text[i + 1])
            i += 2
            continue
        if char in "*?":
            if literal:
                tokens.append("".join(literal))
                literal = []
            tokens.append(_STAR if char == "*" else _ONE)
        else:
            literal.append(char)
        i += 1
    if literal:
        tokens.append("".join(literal))
    return tokens


def _string_matcher(text: str, mods: set[str]) -> Matcher:
    tokens = _tokens(text)
    if "contains" in mods or "endswith" in mods:
        tokens.insert(0, _STAR)
    if "contains" in mods or "startswith" in mods:
        tokens.append(_STAR)
    cased = "cased" in mods
    windash = "windash" in mods
    lead = bool(tokens) and tokens[0] is _STAR
    trail = len(tokens) > 1 and tokens[-1] is _STAR
    core = tokens[int(lead) : len(tokens) - int(trail)]
    if not windash and not cased and all(isinstance(t, str) for t in core):
        literal = "".join(core).casefold()
        kind = {
            (True, True): "contains",
            (True, False): "endswith",
            (False, True): "startswith",
            (False, False): "eq",
        }[(lead, trail)]
        return (kind, literal)
    pattern = re.compile(
        "".join(_token_regex(t, windash) for t in tokens),
        re.DOTALL if cased else re.DOTALL | re.IGNORECASE,
    )
    return ("test", lambda raw, _folded: pattern.fullmatch(raw) is not None)


def _token_regex(token: Any, windash: bool) -> str:
    if token is _STAR:
        return ".*"
    if token is _ONE:
        return "."
    if not windash:
        return re.escape(token)
    out, last = [], 0
    for match in _WINDASH.finditer(token):
        out += [re.escape(token[last : match.start()]), _DASHES]
        last = match.end()
    return "".join([*out, re.escape(token[last:])])


def _value_matcher(value: Any, mods: set[str]) -> Matcher:
    if isinstance(value, bool):
        value = "true" if value else "false"
    elif isinstance(value, int | float):
        value = str(value)
    elif not isinstance(value, str):
        raise SigmaUnsupported("value type", type(value).__name__)
    if "re" in mods:
        flags = (
            (re.IGNORECASE if "i" in mods else 0)
            | (re.MULTILINE if "m" in mods else 0)
            | (re.DOTALL if "s" in mods else 0)
        )
        try:
            pattern = re.compile(value, flags)
        except re.error as exc:
            raise SigmaUnsupported("regex Python cannot compile", f"{value!r}: {exc}") from None
        return ("test", lambda raw, _folded: pattern.search(raw) is not None)
    if "cidr" in mods:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise SigmaUnsupported("invalid cidr value", value) from None
        return ("test", lambda raw, _folded: _in_network(raw, network))
    return _string_matcher(value, mods)


def _in_network(raw: str, network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    try:
        return ipaddress.ip_address(raw.strip()) in network
    except ValueError:
        return False


def _one(matcher: Matcher) -> ValueTest:
    kind, payload = matcher
    if kind == "eq":
        return lambda _raw, folded: folded == payload
    if kind == "startswith":
        return lambda _raw, folded: folded.startswith(payload)
    if kind == "endswith":
        return lambda _raw, folded: folded.endswith(payload)
    if kind == "contains":
        return lambda _raw, folded: payload in folded
    return payload  # type: ignore[no-any-return]


def _any_of(matchers: list[Matcher]) -> ValueTest:
    """One test that holds if any matcher does, with plain literals batched."""
    by_kind: dict[str, list[Any]] = {}
    for kind, payload in matchers:
        by_kind.setdefault(kind, []).append(payload)
    tests: list[ValueTest] = []
    if "eq" in by_kind:
        equal = frozenset(by_kind["eq"])
        tests.append(lambda _raw, folded: folded in equal)
    if "startswith" in by_kind:
        starts = tuple(by_kind["startswith"])
        tests.append(lambda _raw, folded: folded.startswith(starts))
    if "endswith" in by_kind:
        ends = tuple(by_kind["endswith"])
        tests.append(lambda _raw, folded: folded.endswith(ends))
    if "contains" in by_kind:
        parts = by_kind["contains"]
        if len(parts) == 1:
            tests.append(_one(("contains", parts[0])))
        else:
            # longest first, so the alternation is a plain "is any of these in it"
            union = re.compile("|".join(re.escape(p) for p in sorted(parts, key=len, reverse=True)))
            tests.append(lambda _raw, folded: union.search(folded) is not None)
    tests += by_kind.get("test", [])
    if len(tests) == 1:
        return tests[0]

    def any_test(raw: str, folded: str) -> bool:
        for test in tests:  # noqa: SIM110 (a loop is faster than any()/all() here)
            if test(raw, folded):
                return True
        return False

    return any_test


def _all_of(matchers: list[Matcher]) -> ValueTest:
    tests = [_one(m) for m in matchers]

    def all_test(raw: str, folded: str) -> bool:
        for test in tests:  # noqa: SIM110 (a loop is faster than any()/all() here)
            if not test(raw, folded):
                return False
        return True

    return all_test


def _all_checks(checks: list[Check]) -> Check:
    if len(checks) == 1:
        return checks[0]
    if len(checks) == 2:
        first, second = checks
        return lambda ctx: first(ctx) and second(ctx)

    def all_check(ctx: _Context) -> bool:
        for check in checks:  # noqa: SIM110 (a loop is faster than any()/all() here)
            if not check(ctx):
                return False
        return True

    return all_check


def _any_checks(checks: list[Check]) -> Check:
    if len(checks) == 1:
        return checks[0]

    def any_check(ctx: _Context) -> bool:
        for check in checks:  # noqa: SIM110 (a loop is faster than any()/all() here)
            if check(ctx):
                return True
        return False

    return any_check


# --------------------------------------------------------------------------- selections


@dataclass(slots=True)
class _FieldTest:
    """One ``field|modifiers: value(s)`` line of a selection, compiled into ``check``."""

    field: str
    text: str  # as written, for "why it matched"
    check: Check
    event_ids: frozenset[int] | None = None  # set for a plain EventID condition
    # File names the value must end in, when every value pins one down (see SigmaIndex)
    anchors: frozenset[str] | None = None

    def explain(self, ctx: _Context) -> str:
        value = ctx.value(self.field)
        shown = "absent" if value is None else _short(value)
        return f"{self.text}: {shown}"


def _field_check(name: str, test: ValueTest | None, null: bool, exists: bool | None) -> Check:
    if exists is not None:
        return lambda ctx: (ctx.value(name) is not None) == exists

    def check(ctx: _Context) -> bool:
        folded = ctx.folded(name)
        if not folded:  # absent or empty
            if folded is None or test is None:
                return null
            return null or test("", "")
        return test is not None and test(ctx.value(name), folded)  # type: ignore[arg-type]

    return check


@dataclass(slots=True)
class _KeywordTest:
    """Keywords: any of the values appears in any field of the event."""

    text: str
    check: Check
    event_ids: frozenset[int] | None = None
    field: str = ""

    def explain(self, ctx: _Context) -> str:
        return f"keywords {self.text}"


Test = _FieldTest | _KeywordTest


@dataclass(slots=True)
class _Selection:
    name: str
    alternatives: tuple[tuple[Test, ...], ...]  # OR of ANDs
    check: Check = field(init=False)

    def __post_init__(self) -> None:
        self.check = _any_checks([_all_checks([t.check for t in alt]) for alt in self.alternatives])

    def explain(self, ctx: _Context) -> list[str]:
        for alt in self.alternatives:
            if all(t.check(ctx) for t in alt):
                return [t.explain(ctx) for t in alt]
        return []

    def event_ids(self) -> frozenset[int] | None:
        ids: set[int] = set()
        for alt in self.alternatives:
            own = next((t.event_ids for t in alt if t.event_ids is not None), None)
            if own is None:
                return None
            ids |= own
        return frozenset(ids)


def _compile_selection(name: str, body: Any) -> _Selection:
    if isinstance(body, dict):
        return _Selection(name, (_compile_map(body),))
    if isinstance(body, list) and body and all(isinstance(item, dict) for item in body):
        return _Selection(name, tuple(_compile_map(item) for item in body))
    if isinstance(body, list | str | int) and not isinstance(body, bool):
        values = body if isinstance(body, list) else [body]
        if any(isinstance(v, dict | list) for v in values):
            raise SigmaUnsupported("selection mixing keywords and field maps", name)
        return _Selection(name, ((_keywords(values, set()),),))
    raise SigmaUnsupported("selection shape", f"{name}: {type(body).__name__}")


def _compile_map(body: dict[str, Any]) -> tuple[Test, ...]:
    if not body:
        raise SigmaUnsupported("empty selection")
    return tuple(_compile_field(str(key), value) for key, value in body.items())


def _compile_field(key: str, value: Any) -> Test:
    name, *mod_list = key.split("|")
    mods = set(mod_list)
    unknown = mods - _MODIFIERS
    if unknown:
        raise SigmaUnsupported(f"modifier |{sorted(unknown)[0]}", key)
    if mods & {"i", "m", "s"} and "re" not in mods:
        raise SigmaUnsupported("modifier |i, |m or |s without |re", key)
    values = value if isinstance(value, list) else [value]
    if not name:
        return _keywords(values, mods)
    if "exists" in mods:
        if not isinstance(value, bool):
            raise SigmaUnsupported("|exists needs true or false", key)
        return _FieldTest(
            name, f"{key}: {str(value).lower()}", _field_check(name, None, False, value)
        )
    if not values:
        raise SigmaUnsupported("empty value list", key)
    null = any(v is None for v in values)
    matchers = [_value_matcher(v, mods) for v in values if v is not None]
    test = None if not matchers else _all_of(matchers) if "all" in mods else _any_of(matchers)
    anchors = None if null or "all" in mods else _anchors(matchers)
    event_ids = None
    if name == "EventID" and not mods and not null:
        try:
            event_ids = frozenset(int(v) for v in values)
        except (TypeError, ValueError):
            event_ids = None
    shown = _shown(values)
    return _FieldTest(
        name,
        f"{key} {shown}" if mods else f"{name} = {shown}",
        _field_check(name, test, null, None),
        event_ids=event_ids,
        anchors=anchors,
    )


def _anchors(matchers: list[Matcher]) -> frozenset[str] | None:
    """The last path element a matching value must have, for each value; None if
    any value does not pin it down. ``x`` equals and ``endswith \\x`` both mean the
    value's last element (after the last backslash) is exactly ``x``."""
    names: set[str] = set()
    for kind, payload in matchers:
        if kind == "eq" or (kind == "endswith" and "\\" in payload and not payload.endswith("\\")):
            names.add(basename(payload))
        else:
            return None
    return frozenset(names)


def basename(value: str) -> str:
    """The part after the last backslash: a file name for a path, a value name for a key."""
    return value.rsplit("\\", 1)[-1]


def _keywords(values: list[Any], mods: set[str]) -> _KeywordTest:
    unknown = mods - {"all", "cased", "windash", "contains"}
    if unknown:
        raise SigmaUnsupported(f"keyword modifier |{sorted(unknown)[0]}")
    if any(v is None for v in values) or not values:
        raise SigmaUnsupported("empty or null keyword")
    tests = [_one(_value_matcher(v, mods | {"contains"})) for v in values]
    match_all = "all" in mods

    def check(ctx: _Context) -> bool:
        fields = ctx.all_folded()
        hits = (any(test(v, v) for v in fields) for test in tests)
        return all(hits) if match_all else any(hits)

    return _KeywordTest(_shown(values), check)


def _shown(values: list[Any]) -> str:
    """Values as the rule author wrote them, for "why it matched"."""
    texts = ["null" if v is None else str(v) for v in values]
    return texts[0] if len(texts) == 1 else "[" + ", ".join(texts) + "]"


# --------------------------------------------------------------------------- conditions

Node = tuple[Any, ...]  # ("id", name) | ("and", [..]) | ("or", [..]) | ("not", n) | ("of", ..)

_TOKEN = re.compile(r"\(|\)|[^\s()]+")


class _Parser:
    """and / or / not / ( ) / "1 of x*" / "all of them", with not > and > or."""

    def __init__(self, text: str, names: list[str]) -> None:
        self.tokens = _TOKEN.findall(text)
        self.pos = 0
        self.names = names
        self.text = text

    def parse(self) -> Node:
        if not self.tokens:
            raise SigmaUnsupported("empty condition")
        node = self._or()
        if self.pos != len(self.tokens):
            raise SigmaUnsupported("condition syntax", self.text)
        return node

    def _peek(self) -> str | None:
        return self.tokens[self.pos].lower() if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        if self.pos >= len(self.tokens):
            raise SigmaUnsupported("condition syntax", self.text)
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def _or(self) -> Node:
        parts = [self._and()]
        while self._peek() == "or":
            self.pos += 1
            parts.append(self._and())
        return parts[0] if len(parts) == 1 else ("or", parts)

    def _and(self) -> Node:
        parts = [self._not()]
        while self._peek() == "and":
            self.pos += 1
            parts.append(self._not())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def _not(self) -> Node:
        if self._peek() == "not":
            self.pos += 1
            return ("not", self._not())
        return self._atom()

    def _atom(self) -> Node:
        token = self._take()
        lower = token.lower()
        if token == "(":
            node = self._or()
            if self._take() != ")":
                raise SigmaUnsupported("condition syntax", self.text)
            return node
        if lower in {"and", "or", ")"}:
            raise SigmaUnsupported("condition syntax", self.text)
        if (lower.isdigit() or lower in {"all", "any"}) and self._peek() == "of":
            self.pos += 1
            target = self._take()
            if target.lower() == "them":
                names = [n for n in self.names if not n.startswith("_")]
            else:
                names = [n for n in self.names if fnmatch.fnmatchcase(n, target)]
            if not names:
                raise SigmaUnsupported("condition names no selection", target)
            count = len(names) if lower == "all" else (1 if lower == "any" else int(lower))
            return ("of", count, names)
        if token not in self.names:
            raise SigmaUnsupported("condition names no selection", token)
        return ("id", token)


def _evaluator(node: Node, selections: dict[str, _Selection]) -> Callable[[_Context], bool]:
    kind = node[0]
    if kind == "id":
        return selections[node[1]].check
    if kind == "not":
        inner = _evaluator(node[1], selections)
        return lambda ctx: not inner(ctx)
    if kind == "of":
        count, names = node[1], node[2]
        parts = [selections[n].check for n in names]
        if count == 1:
            return _any_checks(parts)
        if count >= len(parts):
            return _all_checks(parts)
        return lambda ctx: sum(1 for p in parts if p(ctx)) >= count
    children = [_evaluator(child, selections) for child in node[1]]
    return _all_checks(children) if kind == "and" else _any_checks(children)


def _positive(node: Node, negated: bool = False) -> list[str]:
    """Selections that count *for* a match (not under a "not"), for explanations."""
    kind = node[0]
    if kind == "id":
        return [] if negated else [node[1]]
    if kind == "not":
        return _positive(node[1], not negated)
    if kind == "of":
        return [] if negated else list(node[2])
    return [name for child in node[1] for name in _positive(child, negated)]


def _event_ids(node: Node, selections: dict[str, _Selection]) -> frozenset[int] | None:
    """Event IDs the condition can only match, or None. Lets the engine index the rule."""
    kind = node[0]
    if kind == "id":
        return selections[node[1]].event_ids()
    if kind == "not":
        return None
    if kind == "of":
        count, names = node[1], node[2]
        parts = [selections[n].event_ids() for n in names]
        return _intersect(parts) if count >= len(names) else _union(parts)
    parts = [_event_ids(child, selections) for child in node[1]]
    return _intersect(parts) if kind == "and" else _union(parts)


Anchor = tuple[str, frozenset[str]]  # (field, last path elements one of which it must have)


def _anchor(node: Node, selections: dict[str, _Selection]) -> list[Anchor] | None:
    """Necessary conditions of the form "field ends in one of these names", as a list
    (any one may hold), or None when the condition cannot be pinned down that way."""
    kind = node[0]
    if kind == "id":
        return _selection_anchor(selections[node[1]])
    if kind == "not":
        return None
    if kind == "of":
        count, names = node[1], node[2]
        parts = [_selection_anchor(selections[n]) for n in names]
        return _narrowest(parts) if count >= len(names) else _either(parts)
    parts = [_anchor(child, selections) for child in node[1]]
    return _narrowest(parts) if kind == "and" else _either(parts)


def _selection_anchor(selection: _Selection) -> list[Anchor] | None:
    options: list[Anchor] = []
    for alt in selection.alternatives:
        own = [
            (t.field, t.anchors) for t in alt if isinstance(t, _FieldTest) and t.anchors is not None
        ]
        if not own:
            return None
        options.append(min(own, key=lambda a: len(a[1])))
    return options


def _narrowest(parts: list[list[Anchor] | None]) -> list[Anchor] | None:
    known = [p for p in parts if p is not None]
    return min(known, key=lambda p: sum(len(a[1]) for a in p)) if known else None


def _either(parts: list[list[Anchor] | None]) -> list[Anchor] | None:
    if any(p is None for p in parts):
        return None
    return [a for p in parts for a in p]  # type: ignore[union-attr]


def _intersect(parts: list[frozenset[int] | None]) -> frozenset[int] | None:
    known = [p for p in parts if p is not None]
    if not known:
        return None
    result = known[0]
    for part in known[1:]:
        result &= part
    return result


def _union(parts: list[frozenset[int] | None]) -> frozenset[int] | None:
    if any(p is None for p in parts):
        return None
    return frozenset().union(*parts)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- selector


@dataclass(slots=True, eq=False)
class SigmaSelector:
    """The compiled detection of one Sigma rule; plugs into the engine like a Selector."""

    branches: tuple[Branch, ...]
    condition: str
    selections: dict[str, _Selection]
    root: Callable[[_Context], bool]
    positive: tuple[str, ...]
    ids: frozenset[int] | None
    anchor: list[Anchor] | None = None

    def test(self, event: Event) -> list[str] | None:
        ctx = _context(event)
        for branch in self.branches:
            if branch.accepts(ctx.channel, event, ctx):
                break
        else:
            return None
        if ctx.field_map is not branch.field_map:
            ctx.use(branch.field_map)
        if not self.root(ctx):
            return None
        reasons = [f"Sigma condition: {self.condition}"]
        for name in self.positive:
            selection = self.selections[name]
            if selection.check(ctx):
                reasons += [f"{name}: {line}" for line in selection.explain(ctx)]
        return reasons

    def event_ids(self) -> frozenset[int] | None:
        if all(b.event_ids is not None for b in self.branches):
            return frozenset().union(*(b.event_ids for b in self.branches))  # type: ignore[arg-type]
        return self.ids

    def describe(self) -> str:
        return f"Sigma condition: {self.condition}"


# --------------------------------------------------------------------------- rules


def parse_sigma(
    doc: Any, path: Path | None = None, statuses: frozenset[str] = DEFAULT_STATUSES
) -> Rule:
    """One Sigma rule document -> Rule. Raises SigmaUnsupported for anything not run.

    A rule whose status is not in ``statuses`` is skipped as "status <name>". A rule
    with no status at all is kept: it is usually a local rule, not one from SigmaHQ.
    """
    if not isinstance(doc, dict):
        raise SigmaUnsupported("not a Sigma rule", "the file is not a YAML mapping")
    if "correlation" in doc:
        raise SigmaUnsupported("correlation rule")
    if "filter" in doc and "detection" not in doc:
        raise SigmaUnsupported("filter rule")
    if "detection" not in doc or "logsource" not in doc or "title" not in doc:
        raise SigmaUnsupported("not a Sigma rule", "no title, logsource or detection")
    status = str(doc.get("status") or "").lower()
    if status and status not in statuses:
        raise SigmaUnsupported(f"status {status}")

    branches, logsource = _logsource(doc["logsource"])
    detection = doc["detection"]
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaUnsupported("not a Sigma rule", "detection has no condition")
    if "timeframe" in detection:
        raise SigmaUnsupported("timeframe (aggregation)")
    condition = _condition_text(detection["condition"])

    names = [str(k) for k in detection if k not in {"condition", "timeframe"}]
    selections = {name: _compile_selection(name, detection[name]) for name in names}
    tree = _Parser(condition, names).parse()
    selector = SigmaSelector(
        branches=branches,
        condition=condition,
        selections=selections,
        root=_evaluator(tree, selections),
        positive=tuple(dict.fromkeys(_positive(tree))),
        ids=_event_ids(tree, selections),
        anchor=_anchor(tree, selections),
    )

    level = str(doc.get("level") or "medium").lower()
    if level not in LEVELS:
        raise SigmaUnsupported("unknown level", level)
    rule_id = str(doc.get("id") or (path.stem if path else doc["title"]))
    techniques = _techniques(doc.get("tags") or [])
    category = str((doc["logsource"] or {}).get("category") or "")
    meta = [
        ("Source", "Sigma"),
        ("Sigma ID", rule_id),
        ("Level", level),
        ("Status", status or "-"),
        ("Author", " ".join(str(doc.get("author") or "-").split())),
        ("Date", " / ".join(str(doc[k]) for k in ("date", "modified") if doc.get(k)) or "-"),
        ("Logsource", logsource),
        ("Condition", condition),
    ]
    if path is not None:
        meta.append(("File", path.name))
    return Rule(
        id=rule_id,
        title=" ".join(str(doc["title"]).split()),
        description=" ".join(str(doc.get("description") or "").split()),
        severity=LEVELS[level],
        techniques=techniques,
        logic=SingleLogic(selector),
        false_positives=_strings(doc.get("falsepositives")),
        references=_strings(doc.get("references")),
        details=CATEGORY_DETAILS.get(category) or _details_from(selections, selector.positive),
        covers_tracks=any(t.id in COVERS_TRACKS_TECHNIQUES for t in techniques),
        source="sigma",
        meta=tuple(meta),
        path=path,
    )


def _logsource(logsource: Any) -> tuple[tuple[Branch, ...], str]:
    if not isinstance(logsource, dict):
        raise SigmaUnsupported("not a Sigma rule", "logsource is not a mapping")
    product = str(logsource.get("product") or "").lower()
    category = str(logsource.get("category") or "").lower()
    service = str(logsource.get("service") or "").lower()
    text = "/".join(p for p in (product, category or service) if p) or "(none)"
    if product != "windows":
        raise SigmaUnsupported(f"logsource product {product or '(none)'}")
    if category:
        if category not in CATEGORIES:
            raise SigmaUnsupported(f"logsource category {category}")
        return CATEGORIES[category], text
    if service:
        if service not in SERVICES:
            raise SigmaUnsupported(f"logsource service {service}")
        return tuple(Branch(c.casefold()) for c in SERVICES[service]), text
    raise SigmaUnsupported("logsource without category or service")


def _condition_text(condition: Any) -> str:
    if isinstance(condition, list):  # an old form: several conditions, any one is enough
        if not condition:
            raise SigmaUnsupported("empty condition")
        condition = " or ".join(f"({c})" for c in condition)
    text = " ".join(str(condition).split())
    if "|" in text:
        raise SigmaUnsupported("aggregation in condition", text)
    if re.search(r"\bnear\b", text, re.IGNORECASE):
        raise SigmaUnsupported("near (temporal) condition", text)
    return text


_TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def _techniques(tags: Any) -> tuple[Technique, ...]:
    """ATT&CK technique and tactic tags -> Techniques. Sigma tags a rule's tactics
    once for the whole rule, so every technique of the rule gets them all."""
    tags = [str(t).lower() for t in tags] if isinstance(tags, list) else []
    tactics = tuple(
        dict.fromkeys(
            name
            for tag in tags
            if tag.startswith("attack.") and (name := tag[7:].replace("_", "-")) in TACTICS
        )
    )
    names = known_technique_names()
    techniques: dict[str, Technique] = {}
    for tag in tags:
        match = _TECHNIQUE_TAG.match(tag)
        if match:
            tid = match.group(1).upper()
            techniques.setdefault(tid, Technique(tid, names.get(tid, ""), tactics))
    return tuple(techniques.values())


@cache
def known_technique_names() -> dict[str, str]:
    """Technique names Vigil knows from its built-in rules (Sigma tags carry only IDs)."""
    from vigil.rules.loader import BUILTIN_DIR, load_rules

    rules, _errors = load_rules([BUILTIN_DIR])
    return {t.id: t.name for rule in rules for t in rule.techniques}


def _strings(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    items = value if isinstance(value, list) else [value]
    return tuple(" ".join(str(v).split()) for v in items if v is not None and str(v).strip())


_TEMPLATE_FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_NOT_EVIDENCE = {"EventID", "Channel", "Provider_Name", "Computer", "ComputerName"}


def _details_from(selections: dict[str, _Selection], positive: Iterable[str]) -> str | None:
    """For service rules: show the first few fields the rule matches on."""
    seen: dict[str, None] = {}
    for name in positive:
        for alt in selections[name].alternatives:
            for test in alt:
                if (
                    isinstance(test, _FieldTest)
                    and test.field not in _NOT_EVIDENCE
                    and _TEMPLATE_FIELD.match(test.field)
                ):
                    seen.setdefault(test.field)
    fields = list(seen)[:3]
    return " ".join(f"{f}={{{f}}}" for f in fields) or None


def _short(value: str, limit: int = 120) -> str:
    flat = " ".join(value.split())
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."


# --------------------------------------------------------------------------- index


class SigmaIndex:
    """Finds the Sigma rules worth testing on an event, so thousands of rules stay fast.

    Rules are bucketed by the channel and event ID their logsource reads. Inside a
    bucket, a rule whose condition requires "Image ends in \\rundll32.exe or
    OriginalFileName is RUNDLL32.EXE" is filed under those names, and is only offered
    events whose Image or OriginalFileName actually ends in one of them. Everything
    else in the bucket is offered every event. Each rule still runs its full test, so
    the index only skips rules that cannot match.
    """

    def __init__(self, rules: Iterable[Rule]) -> None:
        # (channel, event id or None) -> buckets, one per field map
        self._buckets: dict[tuple[str, int | None], list[_Bucket]] = {}
        for rule in rules:
            selector = rule.logic.selectors[0]
            if not isinstance(selector, SigmaSelector):
                raise TypeError(f"{rule.id} is not a Sigma rule")
            for branch in selector.branches:
                ids = branch.event_ids if branch.event_ids is not None else selector.ids
                for event_id in sorted(ids) if ids is not None else [None]:
                    self._bucket(branch.channel, event_id, branch.field_map).add(rule, selector)

    def _bucket(
        self, channel: str, event_id: int | None, field_map: Mapping[str, str] | None
    ) -> _Bucket:
        buckets = self._buckets.setdefault((channel, event_id), [])
        for bucket in buckets:
            if bucket.field_map is field_map:
                return bucket
        bucket = _Bucket(field_map)
        buckets.append(bucket)
        return bucket

    def candidates(self, event: Event) -> list[Rule]:
        ctx = _context(event)
        found: list[Rule] = []
        for key in ((ctx.channel, event.event_id), (ctx.channel, None)):
            for bucket in self._buckets.get(key, ()):
                bucket.collect(ctx, found)
        return list(dict.fromkeys(found))  # a rule can be filed under several names

    def __len__(self) -> int:
        return len({id(r) for buckets in self._buckets.values() for b in buckets for r in b.rules})


@dataclass(slots=True)
class _Bucket:
    field_map: Mapping[str, str] | None
    always: list[Rule] = field(default_factory=list)
    by_name: dict[str, dict[str, list[Rule]]] = field(default_factory=dict)  # field -> name

    @property
    def rules(self) -> list[Rule]:
        anchored = [r for names in self.by_name.values() for rs in names.values() for r in rs]
        return self.always + anchored

    def add(self, rule: Rule, selector: SigmaSelector) -> None:
        if not selector.anchor:
            self.always.append(rule)
            return
        for field_name, names in selector.anchor:
            table = self.by_name.setdefault(field_name, {})
            for name in names:
                table.setdefault(name, []).append(rule)

    def collect(self, ctx: _Context, found: list[Rule]) -> None:
        found += self.always
        if not self.by_name:
            return
        if ctx.field_map is not self.field_map:
            ctx.use(self.field_map)
        for field_name, table in self.by_name.items():
            value = ctx.folded(field_name)
            if value:
                found += table.get(basename(value), ())


# --------------------------------------------------------------------------- loading


def load_sigma(paths: Iterable[Path], statuses: frozenset[str] = DEFAULT_STATUSES) -> SigmaLoad:
    """Load every .yml/.yaml Sigma rule under the given files or folders.

    Rules whose status is not in ``statuses`` are skipped as "status <name>".

    Never raises for a rule: unreadable, invalid or unsupported files are listed in
    ``skipped`` with a reason. A missing path is reported the same way.
    """
    result = SigmaLoad()
    seen: dict[str, Path] = {}
    for path in paths:
        if not path.exists():
            result.skipped.append(SkippedRule(path, "path not found", str(path)))
            continue
        files = (
            [path]
            if path.is_file()
            else sorted(p for p in path.rglob("*") if p.suffix.lower() in {".yml", ".yaml"})
        )
        for file in files:
            result.files += 1
            _load_file(file, result, seen, statuses)
    return result


def _load_file(
    file: Path, result: SigmaLoad, seen: dict[str, Path], statuses: frozenset[str]
) -> None:
    title = ""
    try:
        docs = list(yaml.load_all(file.read_text(encoding="utf-8"), Loader=_YAML_LOADER))
        docs = [d for d in docs if d is not None]
        if len(docs) != 1:
            raise SigmaUnsupported("multi-document rule (action: global)")
        title = str(docs[0].get("title") or "") if isinstance(docs[0], dict) else ""
        rule = parse_sigma(docs[0], file, statuses)
    except SigmaUnsupported as exc:
        result.skipped.append(SkippedRule(file, exc.reason, exc.detail, title))
        return
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        reason = "unreadable file" if isinstance(exc, OSError) else "invalid YAML"
        result.skipped.append(SkippedRule(file, reason, str(exc).splitlines()[0]))
        return
    except Exception as exc:  # a malformed rule must never stop the scan
        result.skipped.append(SkippedRule(file, "malformed rule", f"{type(exc).__name__}: {exc}"))
        return
    if rule.id in seen:
        result.skipped.append(
            SkippedRule(file, "duplicate id", f"{rule.id} also in {seen[rule.id].name}", title)
        )
        return
    seen[rule.id] = file
    result.rules.append(rule)
