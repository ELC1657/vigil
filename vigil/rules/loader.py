"""Load and validate YAML rule files.

Rules are parsed with PyYAML's BaseLoader, which keeps every scalar as a
string. That is deliberate: with the default loader ``TicketEncryptionType: 0x17``
would silently become the integer 23 and never match the "0x17" in the log.
Numbers that really are numbers (threshold, event IDs) are converted here, with
a clear error if they are not valid.

Validation is strict (unknown keys are errors) so a typo such as ``treshold``
fails loudly instead of producing a rule that never fires.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from vigil.engine.details import check_template
from vigil.engine.matcher import Block, Condition, Op, Selector
from vigil.models import Severity, Technique
from vigil.rules.schema import Logic, Rule, SequenceLogic, SingleLogic, ThresholdLogic

BUILTIN_DIR = Path(__file__).parent / "builtin"

# ATT&CK enterprise tactics, in kill-chain order (used for display order too).
TACTICS = (
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    # Newer ATT&CK releases split defense-evasion into these two; SigmaHQ uses them.
    "stealth",
    "defense-impairment",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
)

_RULE_KEYS = {
    "id",
    "title",
    "description",
    "severity",
    "attack",
    "logic",
    "false_positives",
    "references",
    "details",
    "suppresses",
    "covers_tracks",
}
_REQUIRED = ("id", "title", "description", "severity", "attack", "logic")
_SINGLE_KEYS = {"type", "match", "exclude"}
_LOGIC_KEYS = {
    "single": _SINGLE_KEYS,
    "threshold": _SINGLE_KEYS | {"group_by", "threshold", "window", "distinct"},
    "sequence": {"type", "first", "then", "join", "window"},
}

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_WINDOW_RE = re.compile(r"^(\d+)\s*([smhd])$")
_WINDOW_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


class RuleError(ValueError):
    """A rule file is invalid. The message says which file and what is wrong."""


def load_rules(paths: Iterable[Path]) -> tuple[list[Rule], list[RuleError]]:
    """Load every *.yml / *.yaml under the given files or folders.

    Bad files are reported, not fatal: you get the valid rules and a list of errors.
    """
    rules: list[Rule] = []
    errors: list[RuleError] = []
    seen: dict[str, Path | None] = {}
    for file in _rule_files(paths, errors):
        try:
            rule = load_rule_file(file)
        except RuleError as exc:
            errors.append(exc)
            continue
        if rule.id in seen:
            errors.append(
                RuleError(f"{file}: duplicate rule id {rule.id!r} (also in {seen[rule.id]})")
            )
            continue
        seen[rule.id] = file
        rules.append(rule)
    for rule in rules:
        # Checked across the whole set: a typo would silently suppress nothing.
        for target in rule.suppresses:
            if target not in seen:
                errors.append(RuleError(f"{rule.path}: suppresses unknown rule {target!r}"))
    return rules, errors


def load_rule_file(path: Path) -> Rule:
    try:
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise RuleError(f"{path}: cannot read YAML: {exc}") from exc
    try:
        return parse_rule(data, path)
    except RuleError as exc:
        raise RuleError(f"{path}: {exc}") from exc


def parse_rule(data: Any, path: Path | None = None) -> Rule:
    """Validate a rule given as a (string-valued) mapping and build a Rule."""
    data = _mapping(data, "rule")
    _check_keys(data, _RULE_KEYS, "rule")
    for key in _REQUIRED:
        if key not in data:
            raise RuleError(f"missing required key {key!r}")

    rule_id = _string(data["id"], "id")
    if not _ID_RE.match(rule_id):
        raise RuleError(f"id {rule_id!r} must be lowercase letters, digits and dashes")
    try:
        severity = Severity.parse(_string(data["severity"], "severity"))
    except ValueError as exc:
        raise RuleError(str(exc)) from None

    logic = _logic(data["logic"])
    details = None
    if "details" in data:
        details = _string(data["details"], "details")
        try:
            check_template(details, sequence=isinstance(logic, SequenceLogic))
        except ValueError as exc:
            raise RuleError(str(exc)) from None
    suppresses = _string_list(data.get("suppresses", []), "suppresses", allow_scalar=True)
    if rule_id in suppresses:
        raise RuleError("a rule cannot suppress itself")
    covers_tracks = _bool(data.get("covers_tracks", "false"), "covers_tracks")

    return Rule(
        id=rule_id,
        title=_string(data["title"], "title"),
        description=" ".join(_string(data["description"], "description").split()),
        severity=severity,
        techniques=_techniques(data["attack"]),
        logic=logic,
        false_positives=_string_list(data.get("false_positives", []), "false_positives"),
        references=_string_list(data.get("references", []), "references"),
        details=details,
        suppresses=suppresses,
        covers_tracks=covers_tracks,
        path=path,
    )


# --------------------------------------------------------------------------- sections


def _techniques(value: Any) -> tuple[Technique, ...]:
    items = _list(value, "attack")
    if not items:
        raise RuleError("attack: at least one technique is required")
    techniques = []
    for i, item in enumerate(items):
        where = f"attack[{i}]"
        item = _mapping(item, where)
        _check_keys(item, {"technique", "name", "tactic"}, where)
        technique_id = _string(item.get("technique"), f"{where}.technique")
        if not _TECHNIQUE_RE.match(technique_id):
            raise RuleError(
                f"{where}.technique {technique_id!r} is not an ATT&CK ID like T1110.003"
            )
        tactics = _string_list(item.get("tactic"), f"{where}.tactic", allow_scalar=True)
        for tactic in tactics:
            if tactic not in TACTICS:
                raise RuleError(f"{where}.tactic {tactic!r} is not an ATT&CK tactic")
        if not tactics:
            raise RuleError(f"{where}.tactic is required")
        techniques.append(
            Technique(
                id=technique_id, name=_string(item.get("name"), f"{where}.name"), tactics=tactics
            )
        )
    return tuple(techniques)


def _logic(value: Any) -> Logic:
    logic = _mapping(value, "logic")
    kind = _string(logic.get("type", "single"), "logic.type")
    if kind not in _LOGIC_KEYS:
        raise RuleError(f"logic.type {kind!r} must be one of: {', '.join(_LOGIC_KEYS)}")
    _check_keys(logic, _LOGIC_KEYS[kind], "logic")
    if kind == "sequence":
        return _sequence(logic)

    selector = _selector(logic, "logic")
    if kind == "single":
        return SingleLogic(selector=selector)

    _require(logic, ("group_by", "threshold", "window"), "threshold")
    group_by = _string_list(logic["group_by"], "logic.group_by", allow_scalar=True)
    if not group_by:
        raise RuleError("logic.group_by needs at least one field")
    for name in group_by:
        _field_name(name, "logic.group_by")
    distinct = None
    if "distinct" in logic:
        distinct = _field_name(_string(logic["distinct"], "logic.distinct"), "logic.distinct")
    return ThresholdLogic(
        selector=selector,
        group_by=group_by,
        threshold=_threshold(logic["threshold"]),
        window=parse_window(_string(logic["window"], "logic.window")),
        distinct=distinct,
    )


def _sequence(logic: dict[str, Any]) -> SequenceLogic:
    _require(logic, ("first", "then", "join", "window"), "sequence")
    steps = []
    for step in ("first", "then"):
        block = _mapping(logic[step], f"logic.{step}")
        _check_keys(block, {"match", "exclude"}, f"logic.{step}")
        steps.append(_selector(block, f"logic.{step}"))
    join_map = _mapping(logic["join"], "logic.join")
    if not join_map:
        raise RuleError("logic.join needs at least one 'first_field: then_field' pair")
    join = tuple(
        (
            _field_name(first, "logic.join"),
            _field_name(_string(then, f"logic.join.{first}"), f"logic.join.{first}"),
        )
        for first, then in join_map.items()
    )
    return SequenceLogic(
        first=steps[0],
        then=steps[1],
        join=join,
        window=parse_window(_string(logic["window"], "logic.window")),
    )


def _selector(block: dict[str, Any], where: str) -> Selector:
    if "match" not in block:
        raise RuleError(f"{where}.match is required")
    raw_match = block["match"]
    if isinstance(raw_match, list):  # a list of blocks: any one of them may match
        if not raw_match:
            raise RuleError(f"{where}.match must not be an empty list")
        match = tuple(_block(b, f"{where}.match[{i}]") for i, b in enumerate(raw_match))
    else:
        match = (_block(raw_match, f"{where}.match"),)
    exclude_items = block.get("exclude") or []
    exclude = tuple(
        _block(item, f"{where}.exclude[{i}]")
        for i, item in enumerate(_list(exclude_items, f"{where}.exclude"))
    )
    return Selector(match=match, exclude=exclude)


def parse_selector(block: dict[str, Any], where: str) -> Selector:
    """A ``match`` (map or list of maps) plus optional ``exclude``, as in a rule.

    Also used by the allowlist, so suppressions are written in the rule syntax."""
    return _selector(block, where)


def _require(logic: dict[str, Any], keys: tuple[str, ...], kind: str) -> None:
    for key in keys:
        if key not in logic:
            raise RuleError(f"logic.{key} is required for {kind} rules")


def _block(value: Any, where: str) -> Block:
    mapping = _mapping(value, where)
    if not mapping:
        raise RuleError(f"{where} must contain at least one condition")
    return Block(tuple(_condition(key, raw, f"{where}.{key}") for key, raw in mapping.items()))


def _condition(key: str, raw: Any, where: str) -> Condition:
    name, _, modifier = key.partition("|")
    _field_name(name, where)
    try:
        op = Op(modifier) if modifier else Op.EQUALS
    except ValueError:
        allowed = ", ".join(o.value for o in Op)
        raise RuleError(f"{where}: unknown modifier {modifier!r} (allowed: {allowed})") from None

    values = _string_list(raw, where, allow_scalar=True)
    if not values:
        raise RuleError(f"{where}: needs at least one value")

    if op is Op.EXISTS:
        if len(values) != 1 or values[0].lower() not in {"true", "false"}:
            raise RuleError(f"{where}: exists takes true or false")
        return Condition(name, op, (values[0].lower(),))
    if op is Op.REGEX:
        try:
            patterns = tuple(re.compile(v, re.IGNORECASE) for v in values)
        except re.error as exc:
            raise RuleError(f"{where}: invalid regex: {exc}") from None
        return Condition(name, op, values, patterns, written=values)
    if name == "event_id" and op is Op.EQUALS:
        for v in values:
            if not v.isdigit():
                raise RuleError(f"{where}: event IDs must be numbers, got {v!r}")
        values = tuple(str(int(v)) for v in values)
    return Condition(name, op, tuple(v.casefold() for v in values), written=values)


# --------------------------------------------------------------------------- primitives


def parse_window(text: str) -> timedelta:
    match = _WINDOW_RE.match(text.strip().lower())
    if not match or int(match.group(1)) == 0:
        raise RuleError(f"window {text!r} must look like 30s, 5m, 2h or 1d")
    return timedelta(**{_WINDOW_UNITS[match.group(2)]: int(match.group(1))})


def _bool(value: Any, where: str) -> bool:
    text = _string(value, where).strip().lower()
    if text not in {"true", "false"}:
        raise RuleError(f"{where} must be true or false, got {text!r}")
    return text == "true"


def _threshold(value: Any) -> int:
    text = _string(value, "logic.threshold")
    if not text.isdigit() or int(text) < 2:
        raise RuleError(f"logic.threshold must be a whole number of at least 2, got {text!r}")
    return int(text)


def _field_name(name: str, where: str) -> str:
    if not _FIELD_RE.match(name):
        raise RuleError(f"{where}: {name!r} is not a valid field name")
    return name


def _mapping(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RuleError(f"{where} must be a mapping")
    return value


def _list(value: Any, where: str) -> list[Any]:
    if not isinstance(value, list):
        raise RuleError(f"{where} must be a list")
    return value


def _string(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RuleError(f"{where} must be a non-empty string")
    return value.strip()


def _string_list(value: Any, where: str, allow_scalar: bool = False) -> tuple[str, ...]:
    if allow_scalar and isinstance(value, str):
        value = [value]
    if value in ("", None):
        return ()
    items = _list(value, where)
    return tuple(_string(v, f"{where}[{i}]") for i, v in enumerate(items))


def _check_keys(data: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise RuleError(
            f"{where}: unknown key(s) {', '.join(unknown)} (allowed: {', '.join(sorted(allowed))})"
        )


def _rule_files(paths: Iterable[Path], errors: list[RuleError]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            files.extend(
                sorted(p for p in path.rglob("*") if p.suffix.lower() in {".yml", ".yaml"})
            )
        else:
            errors.append(RuleError(f"{path}: no such rule file or folder"))
    return files
