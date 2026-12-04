"""Render a rule's ``details`` template: the key evidence of a detection, in one line.

Templates name fields in braces, the same names rules match on:

    details: "{SourceImage} (access {GrantedAccess})"

* ``{A|B}`` uses the first of A, B that the event has. One rule can then cover
  several event shapes (7045 ImagePath vs 4697 ServiceFileName).
* In sequence rules, ``{first.X}`` reads the first event and ``{then.X}`` the
  follow-up event(s); several follow-ups give "a, b". Plain ``{X}`` means first.
* ``{A|"text"}`` falls back to a quoted literal when A is missing.
* Windows' own "empty" marker "-" counts as missing. A placeholder with no
  value and no literal renders as "-".
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

from vigil.models import Event

_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")
_FIELD = re.compile(r"^(?:(first|then)\.)?([A-Za-z_][A-Za-z0-9_]*)$")
_LITERAL = re.compile(r'^"([^"]*)"$')
_EMPTY = {"", "-"}


def check_template(template: str, sequence: bool) -> None:
    """Raise ValueError if a placeholder is malformed or uses first./then. outside a sequence."""
    for match in _PLACEHOLDER.finditer(template):
        for option in match.group(1).split("|"):
            if _LITERAL.match(option.strip()):
                continue
            parsed = _FIELD.match(option.strip())
            if parsed is None:
                raise ValueError(f"bad placeholder {{{match.group(1)}}} in details")
            if parsed.group(1) and not sequence:
                raise ValueError(f"{{{option}}}: first./then. only work in sequence rules")
    if "{" in _PLACEHOLDER.sub("", template) or "}" in _PLACEHOLDER.sub("", template):
        raise ValueError("unbalanced { } in details")


def render(template: str, first: Event, then: Sequence[Event] = ()) -> str:
    def replace(match: re.Match[str]) -> str:
        for option in match.group(1).split("|"):
            literal = _LITERAL.match(option.strip())
            if literal is not None:
                return literal.group(1)
            parsed = _FIELD.match(option.strip())
            if parsed is None:
                continue
            step, name = parsed.groups()
            if step == "then":
                values = _unique(e.get(name) for e in then)
                if values:
                    return ", ".join(values)
            else:
                value = first.get(name)
                if value is not None and value.strip() not in _EMPTY:
                    return value
        return "-"

    return _PLACEHOLDER.sub(replace, template)


def _unique(values: Iterable[str | None]) -> list[str]:
    seen: dict[str, str] = {}
    for value in values:
        if value is not None and value.strip() not in _EMPTY:
            seen.setdefault(value.lower(), value)
    return list(seen.values())
