"""Shortening long values for tables. The JSON output always keeps the full text."""

from __future__ import annotations

import re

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


def short(text: str, width: int = 70) -> str:
    """One line, paths shortened, cut to ``width`` characters."""
    flat = shorten_paths(" ".join(text.split()))
    return flat if len(flat) <= width else flat[: width - 1] + "…"
