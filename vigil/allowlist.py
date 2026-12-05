"""Allowlist: known-benign hits that should not be raised as alerts.

An allowlist is a YAML file of entries. Each entry names the rules it applies to
(by id, Sigma UUID or title) and, optionally, conditions on the events, written in
the same ``match``/``exclude`` syntax as Vigil rules::

    allow:
      - name: backup-agent-vss
        reason: Nightly backup job creates shadow copies on FS01 (CHG-1042).
        rules: [vss-shadow-copy-delete]
        match:
          host: FS01.corp.local
          account: svc_backup
          process|endswith: \\backupagent.exe

``host`` is short for ``computer``; ``account`` matches either the acting account
(``subject_user``) or the target account (``target_user``). Any other event field
can be used as in a rule. ``rules: "*"`` applies the entry to every rule.

A detection is suppressed only when its rule is named and every one of its events
matches. Suppressed detections are never dropped: the scan keeps them in a separate
list that every output shows as "suppressed by allowlist".
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from itertools import product
from pathlib import Path
from typing import Any

import yaml

from vigil.engine.matcher import Selector
from vigil.models import Detection
from vigil.rules import Rule
from vigil.rules.loader import RuleError, parse_selector

ANY_RULE = "*"
# Field names an allowlist accepts on top of the rule field names.
ALIASES = {"host": ("computer",), "account": ("subject_user", "target_user")}
_ENTRY_KEYS = {"name", "reason", "rules", "match", "exclude"}


class AllowlistError(ValueError):
    """The allowlist file cannot be used. The message names the file and entry."""


@dataclass(slots=True, frozen=True)
class AllowEntry:
    name: str
    reason: str
    rules: tuple[str, ...]  # as written; compared case-insensitively
    selector: Selector | None = None  # None: every hit of the named rules

    def applies_to(self, rule: Rule) -> bool:
        if ANY_RULE in self.rules:
            return True
        wanted = {r.casefold() for r in self.rules}
        return rule.id.casefold() in wanted or rule.title.casefold() in wanted

    def matching_events(self, detection: Detection) -> int:
        """How many of the detection's events the conditions accept."""
        if self.selector is None:
            return len(detection.events)
        return sum(1 for e in detection.events if self.selector.test(e) is not None)

    def describe(self) -> str:
        rules = "any rule" if ANY_RULE in self.rules else ", ".join(self.rules)
        if self.selector is None:
            return rules
        return f"{rules} where {self.selector.describe()}"


@dataclass(slots=True, frozen=True)
class Suppressed:
    """A detection the allowlist suppressed, and the entry that did it."""

    detection: Detection
    entry: AllowEntry


@dataclass(slots=True, frozen=True)
class Allowlist:
    entries: tuple[AllowEntry, ...]
    path: Path | None = None

    def apply(self, detections: Iterable[Detection]) -> tuple[list[Detection], list[Suppressed]]:
        """Split detections into (kept, suppressed). The first matching entry wins.

        A detection where only some events match is kept, with a note in its reasons,
        so an analyst can see the allowlist almost covered it.
        """
        kept: list[Detection] = []
        suppressed: list[Suppressed] = []
        for detection in detections:
            entry, partial = self._entry_for(detection)
            if entry is not None:
                suppressed.append(Suppressed(detection, entry))
                continue
            if partial:
                detection.reasons.append(partial)
            kept.append(detection)
        return kept, suppressed

    def _entry_for(self, detection: Detection) -> tuple[AllowEntry | None, str]:
        partial = ""
        for entry in self.entries:
            if not entry.applies_to(detection.rule):
                continue
            hits = entry.matching_events(detection)
            if hits == len(detection.events):
                return entry, ""
            if hits and not partial:
                partial = (
                    f"allowlist entry {entry.name!r} matched {hits} of "
                    f"{len(detection.events)} events, so the detection was kept"
                )
        return None, partial

    def unused(self, rules: Sequence[Rule]) -> list[AllowEntry]:
        """Entries that name no loaded rule: usually a typo or a rule not loaded."""
        return [e for e in self.entries if not any(e.applies_to(r) for r in rules)]


def load_allowlist(path: Path) -> Allowlist:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise AllowlistError(f"{path}: cannot read file: {exc}") from None
    except yaml.YAMLError as exc:
        raise AllowlistError(f"{path}: invalid YAML: {str(exc).splitlines()[0]}") from None
    return parse_allowlist(data, path)


def parse_allowlist(data: Any, path: Path | None = None) -> Allowlist:
    where = str(path) if path else "allowlist"
    if not isinstance(data, dict) or set(data) != {"allow"}:
        raise AllowlistError(f"{where}: expected a mapping with one key, 'allow'")
    items = data["allow"]
    if not isinstance(items, list) or not items:
        raise AllowlistError(f"{where}: 'allow' must be a non-empty list of entries")
    entries: list[AllowEntry] = []
    names: set[str] = set()
    for index, item in enumerate(items):
        entry = _entry(item, f"{where}: allow[{index}]")
        if entry.name.casefold() in names:
            raise AllowlistError(f"{where}: duplicate entry name {entry.name!r}")
        names.add(entry.name.casefold())
        entries.append(entry)
    return Allowlist(tuple(entries), path)


def _entry(item: Any, where: str) -> AllowEntry:
    if not isinstance(item, dict):
        raise AllowlistError(f"{where} must be a mapping")
    name = item.get("name")
    if isinstance(name, str) and name.strip():
        where = f"{where} ({name.strip()})"
    unknown = sorted(set(item) - _ENTRY_KEYS)
    if unknown:
        allowed = ", ".join(sorted(_ENTRY_KEYS))
        raise AllowlistError(f"{where}: unknown key(s) {', '.join(unknown)} (allowed: {allowed})")
    for key in ("name", "reason"):
        if not isinstance(item.get(key), str) or not item[key].strip():
            raise AllowlistError(f"{where}: '{key}' is required and must be a non-empty string")
    rules = item.get("rules")
    if isinstance(rules, str):
        rules = [rules]
    if (
        not isinstance(rules, list)
        or not rules
        or not all(isinstance(r, str) and r.strip() for r in rules)
    ):
        raise AllowlistError(
            f"{where}: 'rules' is required: a rule id, Sigma id or title, a list of them, or '*'"
        )
    if "exclude" in item and "match" not in item:
        raise AllowlistError(f"{where}: 'exclude' needs a 'match'")
    selector = None
    if "match" in item:
        block = {"match": _expand(item["match"], f"{where}.match")}
        if "exclude" in item:
            exclude = item["exclude"]
            if not isinstance(exclude, list):
                raise AllowlistError(f"{where}.exclude must be a list")
            block["exclude"] = [
                b for i, e in enumerate(exclude) for b in _expand(e, f"{where}.exclude[{i}]")
            ]
        try:
            selector = parse_selector(block, where)
        except RuleError as exc:
            raise AllowlistError(str(exc)) from None
    return AllowEntry(
        name=item["name"].strip(),
        reason=item["reason"].strip(),
        rules=tuple(r.strip() for r in rules),
        selector=selector,
    )


def _expand(value: Any, where: str) -> list[Any]:
    """Replace the ``host`` and ``account`` aliases with the event fields they stand for.

    ``account`` becomes two blocks, one per account field, so it matches either.
    Anything that is not a mapping is passed through for the rule parser to reject.
    """
    blocks = value if isinstance(value, list) else [value]
    if not blocks:
        raise AllowlistError(f"{where} must not be an empty list")
    expanded: list[Any] = []
    for block in blocks:
        if not isinstance(block, dict):
            expanded.append(block)
            continue
        choices: list[list[tuple[str, Any]]] = []
        for key, raw in block.items():
            name, sep, modifier = str(key).partition("|")
            fields = ALIASES.get(name, (name,))
            choices.append([(f"{f}{sep}{modifier}", raw) for f in fields])
        expanded.extend(dict(combo) for combo in product(*choices))
    return expanded
