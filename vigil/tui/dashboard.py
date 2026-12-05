"""Dashboard: severity counts, top techniques, hosts and accounts, scan overview."""

from __future__ import annotations

from collections import Counter

from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Static

from vigil.incidents import story
from vigil.incidents.entities import is_noisy_account
from vigil.models import Detection, Severity
from vigil.scan import ScanResult
from vigil.text import rule_count
from vigil.tui.format import channel_short, severity_text, short_host, stamp

TOP = 8
BAR_WIDTH = 16


class Dashboard(VerticalScroll, can_focus=True):
    """Focusable so it can take the keyboard (and scroll with the arrows) on its tab."""

    DEFAULT_CSS = """
    Dashboard { padding: 0 1; }
    Dashboard #tiles { height: 5; margin-top: 1; }
    Dashboard .tile {
        width: 1fr; height: 5; border: solid $surface-lighten-2; background: $panel;
        content-align: center middle; text-align: center; margin-right: 1;
    }
    Dashboard .tile:last-of-type { margin-right: 0; }
    Dashboard .row { height: auto; margin-top: 1; }
    Dashboard .box { width: 1fr; height: auto; border: solid $surface-lighten-2; margin-right: 1; }
    Dashboard .box:last-of-type { margin-right: 0; }
    Dashboard .box-body { padding: 0 1; height: auto; }
    """

    def __init__(self, result: ScanResult, id: str | None = None) -> None:
        super().__init__(id=id)
        self.result = result

    def compose(self) -> ComposeResult:
        with Horizontal(id="tiles"):
            for severity in sorted(Severity, reverse=True):
                yield Static(id=f"tile-{severity.label}", classes="tile")
            yield Static(id="tile-incidents", classes="tile")
            yield Static(id="tile-events", classes="tile")
        with Horizontal(classes="row"):
            yield _box("Top ATT&CK techniques", "top-techniques")
            yield _box("Top hosts", "top-hosts")
            yield _box("Top accounts", "top-accounts")
        with Horizontal(classes="row"):
            yield _box("Scan", "scan-info")
            yield _box("Incidents", "incident-list")
        if self.result.settings.allowlist is not None:
            with Horizontal(classes="row"):
                yield _box("Suppressed by allowlist", "suppressed-list")

    def on_mount(self) -> None:
        self.refresh_content()
        self.app.theme_changed_signal.subscribe(self, lambda _theme: self.refresh_content())

    def refresh_content(self) -> None:
        detections = self.result.detections
        by_severity = Counter(d.severity for d in detections)
        for severity in Severity:
            count = by_severity.get(severity, 0)
            tile = Text.assemble(
                (f"{count}\n", "bold" if count else "dim"), severity_text(severity)
            )
            self.query_one(f"#tile-{severity.label}", Static).update(tile)
        self.query_one("#tile-incidents", Static).update(
            Text.assemble((f"{len(self.result.incidents)}\n", "bold"), ("incidents", "bold"))
        )
        self.query_one("#tile-events", Static).update(
            Text.assemble((f"{self.result.summary.events:,}\n", "bold"), ("events", "dim"))
        )
        bar = self.app.current_theme.primary
        self.query_one("#top-techniques", Static).update(
            _bars(_technique_counts(detections), bar, "no detections")
        )
        self.query_one("#top-hosts", Static).update(
            _bars(Counter(short_host(h) for d in detections for h in d.hosts), bar, "-")
        )
        accounts = Counter(u for d in detections for u in d.users if not is_noisy_account(u))
        self.query_one("#top-accounts", Static).update(_bars(accounts, bar, "-"))
        self.query_one("#scan-info", Static).update(self._scan_table())
        self.query_one("#incident-list", Static).update(self._incident_table())
        if self.result.settings.allowlist is not None:
            self.query_one("#suppressed-list", Static).update(self._suppressed_table())

    def _scan_table(self) -> Table:
        stats, summary = self.result.stats, self.result.summary
        table = Table.grid(padding=(0, 2))
        table.add_column(style="bold", no_wrap=True)
        table.add_column(overflow="fold")
        table.add_row("Files", f"{stats.files_ok} parsed, {len(stats.files_failed)} skipped")
        table.add_row("Events", f"{summary.events:,}")
        if stats.bad_records:
            table.add_row("Bad records", f"[yellow]{stats.bad_records:,} skipped[/]")
        table.add_row("From", f"{stamp(summary.first)} UTC")
        table.add_row("To", f"{stamp(summary.last)} UTC")
        table.add_row("Hosts", str(len(summary.hosts)))
        channels = ", ".join(channel_short(c) for c, _ in summary.channels.most_common(3))
        table.add_row("Channels", f"{len(summary.channels)}  [dim]{channels}[/]")
        fired = len({d.rule.id for d in self.result.detections})
        table.add_row("Rules", f"{rule_count(self.result.rules)} loaded, {fired} fired")
        settings = self.result.settings
        if any(r.source == "sigma" for r in self.result.rules):
            level = settings.sigma_incident_level
            below = sum(
                1 for d in self.result.detections if d.rule.source == "sigma" and d.severity < level
            )
            table.add_row(
                "Sigma", f"{level.label}+ for incidents  [dim]{below} below, listed only[/]"
            )
        if settings.allowlist is not None:
            table.add_row("Allowlist", f"{len(self.result.suppressed)} hits suppressed")
        return table

    def _suppressed_table(self) -> Table | Text:
        if not self.result.suppressed:
            return Text("No hits matched the allowlist.", style="dim")
        table = Table.grid(padding=(0, 2), expand=True)
        table.add_column(no_wrap=True)
        table.add_column(no_wrap=True, min_width=10)
        table.add_column(overflow="ellipsis", no_wrap=True, ratio=1)
        table.add_column(no_wrap=True)
        table.add_column(overflow="ellipsis", no_wrap=True, ratio=2)
        for item in self.result.suppressed:
            d = item.detection
            table.add_row(
                stamp(d.first_seen),
                severity_text(d.severity),
                Text(d.rule.label),
                Text(", ".join(short_host(h) for h in d.hosts)),
                Text.assemble((item.entry.name, "bold"), ("  " + item.entry.reason, "dim")),
            )
        return table

    def _incident_table(self) -> Table | Text:
        if not self.result.incidents:
            return Text("No incidents: no two different rules linked in time.", style="dim")
        table = Table.grid(padding=(0, 2), expand=True)
        table.add_column(no_wrap=True, min_width=max(len(i.id) for i in self.result.incidents))
        table.add_column(no_wrap=True, min_width=10)
        table.add_column(overflow="ellipsis", no_wrap=True, ratio=1)
        ranked = sorted(self.result.incidents, key=lambda i: (-i.severity, i.first_seen))
        for incident in ranked[:TOP]:
            table.add_row(incident.id, severity_text(incident.severity), story(incident))
        if len(ranked) > TOP:
            table.add_row("", "", f"[dim]+{len(ranked) - TOP} more (press 3)[/]")
        return table


def _box(title: str, body_id: str) -> Vertical:
    return Vertical(
        Static(title, classes="panel-header"),
        Static(id=body_id, classes="box-body"),
        classes="box",
    )


def _technique_counts(detections: list[Detection]) -> Counter[str]:
    counts: Counter[str] = Counter()
    for d in detections:
        for t in d.rule.techniques:
            counts[f"{t.id} {t.name}"] += 1
    return counts


def _bars(counts: Counter[str], colour: str, empty: str) -> Table | Text:
    if not counts:
        return Text(empty, style="dim")
    top = counts.most_common(TOP)
    peak = top[0][1]
    table = Table.grid(padding=(0, 1), expand=True)
    table.add_column(overflow="ellipsis", no_wrap=True, ratio=1)
    table.add_column(justify="right", no_wrap=True)
    table.add_column(no_wrap=True, width=BAR_WIDTH)
    for name, count in top:
        filled = max(1, round(BAR_WIDTH * count / peak))
        table.add_row(name, str(count), Text("█" * filled, style=colour))
    if len(counts) > TOP:
        table.add_row(Text(f"+{len(counts) - TOP} more", style="dim"), "", "")
    return table
