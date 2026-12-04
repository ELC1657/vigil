"""The Vigil Textual app: a load screen first, then the main screen."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import ClassVar

from textual.app import App
from textual.binding import Binding, BindingType

from vigil.rules import Rule
from vigil.scan import ScanResult
from vigil.tui.help import HelpScreen
from vigil.tui.load import LoadScreen
from vigil.tui.main import MainScreen
from vigil.tui.theme import CUSTOM_THEMES, PINNED_THEMES, SKIP_THEMES


class VigilApp(App[None]):
    TITLE = "VIGIL"
    SUB_TITLE = "offline Windows attack-log hunter"

    CSS = """
    Screen { background: $background; color: $text; }
    Header { background: $panel; color: $primary; text-style: bold; }
    Footer { background: $panel; color: $text-muted; }
    Tabs { background: $panel; }
    Tab { background: $panel; color: $text; padding: 0 2; }
    Tab:hover { background: $surface; color: $text; }
    Tab.-active { background: $surface; color: $primary; text-style: bold; }
    .panel-header {
        height: 1; background: $panel; color: $primary; text-style: bold; padding: 0 1;
    }
    DataTable { background: $background; scrollbar-size: 1 1; }
    DataTable > .datatable--header { background: $panel; color: $primary; text-style: bold; }
    Input { border: tall $surface-lighten-2; background: $surface; }
    Input:focus { border: tall $primary; }
    VerticalScroll, OptionList, DataTable {
        scrollbar-color: $primary-darken-3;
        scrollbar-background: $background;
        scrollbar-size: 1 1;
    }
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("q", "quit", "Quit"),
        Binding("t", "next_theme", "Theme"),
        Binding("question_mark", "help", "Help"),
        Binding("ctrl+c", "quit", "Quit", show=False),
    ]

    def __init__(
        self,
        rules: list[Rule],
        path: Path | None = None,
        incident_window: timedelta | None = None,
    ) -> None:
        super().__init__()
        self.rules = rules
        self.start_path = path
        self.incident_window = incident_window
        self.source = ""
        self._themes: list[str] = []
        self._theme_index = 0

    def on_mount(self) -> None:
        for theme in CUSTOM_THEMES:
            self.register_theme(theme)
        available = set(self.available_themes)
        rest = sorted(
            name
            for name in available
            if name not in PINNED_THEMES and not any(s in name.lower() for s in SKIP_THEMES)
        )
        self._themes = [name for name in PINNED_THEMES if name in available] + rest
        self.theme = self._themes[0]
        self.open_loader(self.start_path)

    def open_loader(self, path: Path | None) -> None:
        can_cancel = isinstance(self.screen, MainScreen)
        loader = LoadScreen(self.rules, path, self.incident_window, can_cancel=can_cancel)
        self.push_screen(loader, callback=lambda result: self._loaded(loader, result))

    def _loaded(self, loader: LoadScreen, result: ScanResult | None) -> None:
        if result is None or loader.scanned_path is None:
            return
        self.source = str(loader.scanned_path)
        main = MainScreen(result, self.source)
        if isinstance(self.screen, MainScreen):
            self.switch_screen(main)
        else:
            self.push_screen(main)

    def action_open_logs(self) -> None:
        self.open_loader(Path(self.source) if self.source else self.start_path)

    def action_next_theme(self) -> None:
        self._theme_index = (self._theme_index + 1) % len(self._themes)
        name = self._themes[self._theme_index]
        self.theme = name
        label = name.replace("-", " ").title()
        self.notify(f"Theme: {label}  ({self._theme_index + 1}/{len(self._themes)})", timeout=2)

    def action_help(self) -> None:
        if not isinstance(self.screen, HelpScreen):
            self.push_screen(HelpScreen())
