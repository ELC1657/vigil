"""Colours: the app themes (cycled with t) and the fixed severity colours."""

from __future__ import annotations

from textual.theme import Theme

from vigil.models import Severity

MATRIX_THEME = Theme(
    name="matrix",
    primary="#00FF41",
    secondary="#008F11",
    accent="#00FF41",
    warning="#FFD700",
    error="#FF3131",
    success="#00FF41",
    background="#0D0D0D",
    surface="#111111",
    panel="#1A1A1A",
    dark=True,
)

BLOOD_THEME = Theme(
    name="blood",
    primary="#FF3131",
    secondary="#8B0000",
    accent="#FF6B6B",
    warning="#FFD700",
    error="#FF0000",
    success="#00FF41",
    background="#0D0000",
    surface="#1A0000",
    panel="#2A0000",
    dark=True,
)

CUSTOM_THEMES = (MATRIX_THEME, BLOOD_THEME)
PINNED_THEMES = ("matrix", "blood")  # first in the cycle, matrix is the default
SKIP_THEMES = ("light", "ansi")  # theme names containing these are left out of the cycle

# Severity colours stay the same in every theme so "red" always means the same thing.
SEVERITY_STYLE = {
    Severity.LOW: "#5FAFFF",
    Severity.MEDIUM: "#FFD700",
    Severity.HIGH: "bold #FF5F5F",
    Severity.CRITICAL: "bold #FFFFFF on #AF0000",
}
# Foreground only, for markers drawn on a highlighted (coloured) row.
SEVERITY_COLOUR = {
    Severity.LOW: "#5FAFFF",
    Severity.MEDIUM: "#FFD700",
    Severity.HIGH: "bold #FF5F5F",
    Severity.CRITICAL: "bold #FF2020",
}
SEVERITY_ICON = {
    Severity.LOW: "○",
    Severity.MEDIUM: "◐",
    Severity.HIGH: "●",
    Severity.CRITICAL: "◉",
}
