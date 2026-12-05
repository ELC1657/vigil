"""Command line: `vigil scan`, `vigil report` and `vigil rules` (headless) and `vigil tui`."""

from __future__ import annotations

import json
import logging
from collections import Counter
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.logging import RichHandler
from rich.markup import escape
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn
from rich.table import Table

from vigil import __version__
from vigil.allowlist import Allowlist, AllowlistError, Suppressed, load_allowlist
from vigil.incidents import ESCALATE_AT, story
from vigil.models import Detection, Incident, Severity
from vigil.parsing import FileStats, find_evtx_files
from vigil.parsing.notable import NOTABLE_EVENTS
from vigil.report import build_report, render_html, render_markdown
from vigil.rules import (
    BUILTIN_DIR,
    DEFAULT_STATUSES,
    Rule,
    RuleError,
    SigmaLoad,
    load_rules,
    load_sigma,
    parse_statuses,
)
from vigil.rules.loader import parse_window
from vigil.scan import DEFAULT_SIGMA_INCIDENT_LEVEL, ScanResult, ScanSettings, run_scan
from vigil.text import short

app = typer.Typer(
    help="Vigil: hunt for attacker activity in offline Windows .evtx logs.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()
err_console = Console(stderr=True)

SEVERITY_STYLE = {
    Severity.LOW: "blue",
    Severity.MEDIUM: "yellow",
    Severity.HIGH: "bold red",
    Severity.CRITICAL: "bold white on red",
}

DETAILS_WIDTH = 70  # characters of evidence shown per row; --json has the full text
STORY_WIDTH = 80

RulesOption = Annotated[
    list[Path] | None,
    typer.Option("--rules", "-r", help="Extra rule file or folder (repeatable)."),
]
NoBuiltinOption = Annotated[
    bool, typer.Option("--no-builtin", help="Do not load the built-in rules.")
]
SigmaOption = Annotated[
    list[Path] | None,
    typer.Option(
        "--sigma",
        help="Sigma rule file or folder, e.g. a clone of SigmaHQ's rules/windows (repeatable).",
    ),
]


SigmaStatusOption = Annotated[
    str,
    typer.Option(
        "--sigma-status",
        help=(
            "Sigma rule statuses to load, comma-separated: stable, test, experimental, "
            "deprecated, unsupported. Rules with no status are always loaded."
        ),
    ),
]
SIGMA_STATUS_DEFAULT = ",".join(sorted(DEFAULT_STATUSES))
SigmaLevelOption = Annotated[
    str,
    typer.Option(
        "--sigma-incident-level",
        help=(
            "Sigma detections below this severity are still listed but do not create or "
            "join incidents. Vigil's own rules are not affected."
        ),
    ),
]
IncidentWindowOption = Annotated[
    str,
    typer.Option(
        "--incident-window",
        help="Max gap between related detections in one incident, e.g. 30m, 1h, 1d.",
    ),
]
AllowlistOption = Annotated[
    Path | None,
    typer.Option(
        "--allowlist",
        help="YAML file of known-benign hits to suppress (see docs/allowlist.example.yml).",
    ),
]


@app.callback()
def main(
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Debug logging.")] = False,
    version: Annotated[bool, typer.Option("--version", help="Show the version and exit.")] = False,
) -> None:
    if version:
        console.print(f"vigil {__version__}")
        raise typer.Exit
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(message)s",
        handlers=[RichHandler(console=err_console, show_time=False, show_path=False)],
    )


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(help="An .evtx file or a folder of them.")],
    rules: RulesOption = None,
    no_builtin: NoBuiltinOption = False,
    sigma: SigmaOption = None,
    min_severity: Annotated[
        str,
        typer.Option(
            "--min-severity", "-s", help="Only report low, medium, high or critical and up."
        ),
    ] = "low",
    json_out: Annotated[
        Path | None,
        typer.Option("--json", help="Write summary and detections as JSON to this file."),
    ] = None,
    top: Annotated[int, typer.Option(help="Rows to show in the top-N tables.")] = 10,
    incident_window: IncidentWindowOption = "1h",
    timelines: Annotated[
        bool, typer.Option("--timelines", help="Print a timeline for each incident.")
    ] = False,
    sigma_status: SigmaStatusOption = SIGMA_STATUS_DEFAULT,
    sigma_incident_level: SigmaLevelOption = DEFAULT_SIGMA_INCIDENT_LEVEL.label,
    allowlist: AllowlistOption = None,
) -> None:
    """Parse logs, run the detection rules and print what was found."""
    try:
        floor = Severity.parse(min_severity)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from None
    settings = _settings_or_exit(incident_window, sigma_incident_level, allowlist)
    loaded = _load_rules_or_exit(rules, no_builtin, sigma, sigma_status, settings.allowlist)

    result = _scan_with_progress(path, loaded, settings)

    shown = result.at_least(floor)
    incidents = result.incidents_at_least(floor)
    _print_summary(result, top)
    _print_detections(shown, len(loaded), floor)
    in_incident = {id(d) for i in result.incidents for d in i.detections}
    standalone = sum(1 for d in shown if id(d) not in in_incident)
    _print_incidents(incidents, standalone, floor, incident_window)
    _print_incident_level_note(result)
    if timelines:
        for incident in incidents:
            _print_timeline(incident)
    _print_suppressed(result)

    if json_out is not None:
        payload = _result_dict(result, shown, incidents, top)
        json_out.write_text(json.dumps(payload, indent=2))
        err_console.print(f"[green]wrote[/] {json_out}")


@app.command()
def report(
    path: Annotated[Path, typer.Argument(help="An .evtx file or a folder of them.")],
    output: Annotated[
        Path | None,
        typer.Option(
            "--output", "-o", help="File to write (default report.md, or report.html with --html)."
        ),
    ] = None,
    html: Annotated[
        bool, typer.Option("--html", help="Write a self-contained HTML file instead of Markdown.")
    ] = False,
    rules: RulesOption = None,
    no_builtin: NoBuiltinOption = False,
    sigma: SigmaOption = None,
    min_severity: Annotated[
        str,
        typer.Option(
            "--min-severity", "-s", help="Only report low, medium, high or critical and up."
        ),
    ] = "low",
    incident_window: IncidentWindowOption = "1h",
    sigma_status: SigmaStatusOption = SIGMA_STATUS_DEFAULT,
    sigma_incident_level: SigmaLevelOption = DEFAULT_SIGMA_INCIDENT_LEVEL.label,
    allowlist: AllowlistOption = None,
) -> None:
    """Write a Markdown or HTML report: summary, incidents, detections, ATT&CK, limitations."""
    try:
        floor = Severity.parse(min_severity)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from None
    settings = _settings_or_exit(incident_window, sigma_incident_level, allowlist)
    as_html = html or (output is not None and output.suffix.lower() in {".html", ".htm"})
    target = output or Path("report.html" if as_html else "report.md")
    loaded = _load_rules_or_exit(rules, no_builtin, sigma, sigma_status, settings.allowlist)
    result = _scan_with_progress(path, loaded, settings)
    built = build_report(result, path, floor=floor, window=incident_window)
    target.write_text(render_html(built) if as_html else render_markdown(built), encoding="utf-8")
    suppressed = f", {len(result.suppressed)} suppressed by allowlist" if allowlist else ""
    err_console.print(
        f"[green]wrote[/] {target}: {len(built.detections)} detections, "
        f"{len(built.incidents)} incidents{suppressed}"
    )


@app.command()
def tui(
    path: Annotated[
        Path | None, typer.Argument(help="An .evtx file or folder to load straight away.")
    ] = None,
    rules: RulesOption = None,
    no_builtin: NoBuiltinOption = False,
    sigma: SigmaOption = None,
    incident_window: IncidentWindowOption = "1h",
    sigma_status: SigmaStatusOption = SIGMA_STATUS_DEFAULT,
    sigma_incident_level: SigmaLevelOption = DEFAULT_SIGMA_INCIDENT_LEVEL.label,
    allowlist: AllowlistOption = None,
) -> None:
    """Open the interactive terminal UI."""
    settings = _settings_or_exit(incident_window, sigma_incident_level, allowlist)
    loaded = _load_rules_or_exit(rules, no_builtin, sigma, sigma_status, settings.allowlist)
    from vigil.tui import VigilApp  # Textual loads only when the UI is used

    VigilApp(loaded, path, settings=settings).run()


@app.command("rules")
def rules_command(
    rules: RulesOption = None,
    no_builtin: NoBuiltinOption = False,
    sigma: SigmaOption = None,
    skipped: Annotated[
        bool, typer.Option("--skipped", help="With --sigma: list every skipped Sigma file.")
    ] = False,
    sigma_status: SigmaStatusOption = SIGMA_STATUS_DEFAULT,
) -> None:
    """List the loaded rules, or show why a rule file is invalid.

    With --sigma, Sigma rules are summarised (there can be thousands) and the rules
    that cannot be run are counted by reason.
    """
    native = _load_native_or_exit(rules, no_builtin, allow_none=bool(sigma))
    if native:
        table = Table(title=f"{len(native)} rules", title_justify="left")
        table.add_column("ID", style="cyan", no_wrap=True)
        table.add_column("Severity")
        table.add_column("Type")
        table.add_column("ATT&CK", no_wrap=True)
        table.add_column("Title")
        for rule in sorted(native, key=lambda r: (-r.severity, r.id)):
            table.add_row(
                rule.id,
                _severity(rule.severity),
                rule.kind,
                ", ".join(t.id for t in rule.techniques),
                rule.title,
            )
        console.print(table)
    if sigma:
        _print_sigma_load(_load_sigma_or_exit(sigma, _statuses_or_exit(sigma_status)), skipped)


# --------------------------------------------------------------------------- helpers


def _settings_or_exit(window: str, sigma_level: str, allowlist: Path | None) -> ScanSettings:
    try:
        settings = ScanSettings(
            incident_window=parse_window(window),
            sigma_incident_level=Severity.parse(sigma_level),
        )
    except (ValueError, RuleError) as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from None
    if allowlist is None:
        return settings
    try:
        loaded = load_allowlist(allowlist)
    except AllowlistError as exc:
        err_console.print(f"[red]allowlist error:[/] {escape(str(exc))}")
        raise typer.Exit(2) from None
    return replace(settings, allowlist=loaded)


def _statuses_or_exit(text: str) -> frozenset[str]:
    try:
        return parse_statuses(text)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from None


def _load_rules_or_exit(
    extra: list[Path] | None,
    no_builtin: bool,
    sigma: list[Path] | None = None,
    sigma_status: str = SIGMA_STATUS_DEFAULT,
    allowlist: Allowlist | None = None,
) -> list[Rule]:
    statuses = _statuses_or_exit(sigma_status)
    loaded = _load_native_or_exit(extra, no_builtin, allow_none=bool(sigma))
    if sigma:
        result = _load_sigma_or_exit(sigma, statuses)
        loaded += result.rules
        note = (
            f"; {len(result.skipped)} skipped (vigil rules --sigma ... shows why)"
            if result.skipped
            else ""
        )
        err_console.print(f"[dim]sigma: {len(result.rules)} rules loaded{note}[/]")
    if allowlist is not None:
        for entry in allowlist.unused(loaded):
            # Not an error: the same allowlist is shared across scans with different rules.
            err_console.print(
                f"[yellow]allowlist:[/] entry {escape(entry.name)!r} names no loaded rule "
                f"({escape(', '.join(entry.rules))})"
            )
        err_console.print(f"[dim]allowlist: {len(allowlist.entries)} entries[/]")
    return loaded


def _load_native_or_exit(
    extra: list[Path] | None, no_builtin: bool, allow_none: bool
) -> list[Rule]:
    paths = ([] if no_builtin else [BUILTIN_DIR]) + list(extra or [])
    if not paths:
        if allow_none:
            return []
        err_console.print("[red]No rules: --no-builtin given without --rules or --sigma[/]")
        raise typer.Exit(2)
    loaded, errors = load_rules(paths)
    if errors:
        # A broken rule must not be silently skipped: you would think you are covered.
        for error in errors:
            err_console.print(f"[red]rule error:[/] {error}")
        raise typer.Exit(2)
    return loaded


def _load_sigma_or_exit(
    paths: list[Path], statuses: frozenset[str] = DEFAULT_STATUSES
) -> SigmaLoad:
    missing = [p for p in paths if not p.exists()]
    if missing:
        err_console.print(f"[red]Sigma path not found:[/] {', '.join(map(str, missing))}")
        raise typer.Exit(2)
    result = load_sigma(paths, statuses)
    if not result.rules and not result.skipped:
        err_console.print(f"[red]No .yml Sigma rules in[/] {', '.join(map(str, paths))}")
        raise typer.Exit(2)
    return result


def _print_sigma_load(result: SigmaLoad, list_skipped: bool) -> None:
    by_level = Counter(dict(r.meta).get("Level", "?") for r in result.rules)
    levels = ", ".join(
        f"{by_level[level]} {level}"
        for level in ("critical", "high", "medium", "low", "informational")
        if by_level[level]
    )
    console.print(
        f"[bold]Sigma:[/] {result.files} files, [green]{len(result.rules)} rules loaded[/] "
        f"({levels}), [yellow]{len(result.skipped)} skipped[/]"
    )
    sources = Counter(dict(r.meta).get("Logsource", "?") for r in result.rules)
    table = Table(title="Loaded, by logsource", title_justify="left")
    table.add_column("Logsource")
    table.add_column("Rules", justify="right")
    for name, count in sources.most_common(12):
        table.add_row(name, str(count))
    if len(sources) > 12:
        rest = sum(count for _name, count in sources.most_common()[12:])
        table.add_row(f"[dim]{len(sources) - 12} more logsources[/]", str(rest))
    console.print(table)
    if not result.skipped:
        return
    table = Table(title="Skipped, by reason", title_justify="left")
    table.add_column("Rules", justify="right")
    table.add_column("Reason")
    table.add_column("For example")
    for reason, count in result.reasons():
        examples = [s.path.name for s in result.skipped if s.reason == reason][:2]
        table.add_row(str(count), escape(reason), escape(", ".join(examples)))
    console.print(table)
    if list_skipped:
        table = Table(title="Skipped files", title_justify="left")
        table.add_column("File")
        table.add_column("Reason")
        table.add_column("Detail", overflow="fold")
        for item in sorted(result.skipped, key=lambda s: (s.reason, str(s.path))):
            table.add_row(escape(str(item.path)), escape(item.reason), escape(item.detail))
        console.print(table)
    else:
        console.print("[dim]--skipped lists every skipped file with the detail[/]")


def _scan_with_progress(path: Path, rules: list[Rule], settings: ScanSettings) -> ScanResult:
    """Scan with a progress bar on stderr, so stdout stays clean for the results."""
    try:
        total_files = len(find_evtx_files(path))
    except FileNotFoundError:
        err_console.print(f"[red]No such file or folder:[/] {path}")
        raise typer.Exit(1) from None
    if total_files == 0:
        err_console.print(f"[yellow]No .evtx files found in[/] {path}")
        raise typer.Exit(1)

    with Progress(
        TextColumn("[bold blue]parsing"),
        BarColumn(),
        MofNCompleteColumn(),
        TextColumn("files"),
        TimeElapsedColumn(),
        TextColumn("{task.description}"),
        console=err_console,
        transient=True,
    ) as progress:
        task = progress.add_task("", total=total_files)

        def on_file(file: FileStats, done: int, _total: int) -> None:
            progress.update(task, completed=done, description=file.path.name)

        return run_scan(path, rules, progress=on_file, settings=settings)


def _severity(severity: Severity) -> str:
    return f"[{SEVERITY_STYLE[severity]}]{severity.label}[/]"


def _print_summary(result: ScanResult, top: int) -> None:
    stats, summary = result.stats, result.summary
    overview = Table.grid(padding=(0, 2))
    overview.add_column(style="bold")
    overview.add_column()
    failed = stats.files_failed
    overview.add_row("Files", f"{stats.files_ok} parsed, {len(failed)} skipped")
    overview.add_row("Events", f"{summary.events:,}")
    if stats.bad_records:
        overview.add_row("Bad records", f"[yellow]{stats.bad_records:,} skipped[/]")
    if summary.first and summary.last:
        overview.add_row("First event", summary.first.strftime("%Y-%m-%d %H:%M:%S UTC"))
        overview.add_row("Last event", summary.last.strftime("%Y-%m-%d %H:%M:%S UTC"))
    overview.add_row("Hosts", str(len(summary.hosts)))
    overview.add_row("Channels", str(len(summary.channels)))
    console.print(overview)
    console.print()

    if failed:
        bad = Table(title="Skipped files", title_justify="left", title_style="yellow")
        bad.add_column("File")
        bad.add_column("Reason", style="dim")
        for f in failed:
            bad.add_row(str(f.path), f.error or "")
        console.print(bad)

    console.print(_counter_table("Channels", "Channel", summary.channels.most_common(top)))
    console.print(_counter_table("Hosts", "Computer", summary.hosts.most_common(top)))

    ids = Table(title="Top event IDs", title_justify="left")
    ids.add_column("Event ID", justify="right", style="cyan")
    ids.add_column("Channel")
    ids.add_column("Count", justify="right")
    for (channel, event_id), count in summary.event_ids.most_common(top):
        ids.add_row(str(event_id), channel or "[dim](no channel)[/]", f"{count:,}")
    console.print(ids)

    notable = Table(title="Notable events", title_justify="left")
    notable.add_column("Event ID", justify="right", style="cyan")
    notable.add_column("Channel")
    notable.add_column("Meaning")
    notable.add_column("Count", justify="right")
    for (channel, event_id), meaning in NOTABLE_EVENTS.items():
        count = summary.event_ids.get((channel, event_id), 0)
        if count:
            notable.add_row(str(event_id), channel, meaning, f"{count:,}")
    if notable.row_count:
        console.print(notable)
    else:
        console.print("[dim]Notable events: none of the tracked event IDs are present[/]")


def _print_detections(detections: list[Detection], rule_count: int, floor: Severity) -> None:
    floor_note = "" if floor is Severity.LOW else f" at {floor.label} or above"
    if not detections:
        console.print(f"[green]No detections{floor_note}[/] ({rule_count} rules)")
        return
    table = Table(
        title=f"{len(detections)} detections{floor_note} ({rule_count} rules)",
        title_justify="left",
    )
    table.add_column("First seen (UTC)", no_wrap=True)
    table.add_column("Last seen", no_wrap=True)
    table.add_column("Severity")
    table.add_column("Rule", style="cyan", no_wrap=True, overflow="ellipsis", max_width=44)
    table.add_column("ATT&CK", no_wrap=True)
    table.add_column("Host")
    table.add_column("Accounts")
    table.add_column("Hits", justify="right")
    table.add_column("Events", justify="right")
    table.add_column("Details", overflow="fold")
    for d in detections:
        table.add_row(
            d.first_seen.strftime("%Y-%m-%d %H:%M:%S"),
            _last_seen(d),
            _severity(d.severity),
            escape(d.rule.label),
            ", ".join(t.id for t in d.rule.techniques),
            ", ".join(d.hosts),
            _short_list(d.users),
            str(d.occurrences),
            str(len(d.events)),
            escape(short(d.details, DETAILS_WIDTH)),
        )
    console.print(table)


def _last_seen(d: Detection) -> str:
    """Blank when the detection is a single moment; time only when on the same day."""
    if d.last_seen - d.first_seen < timedelta(seconds=1):
        return ""
    same_day = d.last_seen.date() == d.first_seen.date()
    return d.last_seen.strftime("%H:%M:%S" if same_day else "%Y-%m-%d %H:%M:%S")


def _print_incidents(
    incidents: list[Incident], standalone: int, floor: Severity, window: str
) -> None:
    floor_note = "" if floor is Severity.LOW else f" at {floor.label} or above"
    if not incidents:
        console.print(
            f"[green]No incidents{floor_note}[/] (no two different rules linked within {window})"
        )
        return
    table = Table(
        title=(
            f"{len(incidents)} incidents{floor_note} (2+ different rules linked within {window}; "
            f"{standalone} detections stand alone)"
        ),
        title_justify="left",
    )
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Severity")
    table.add_column("First seen (UTC)", no_wrap=True)
    table.add_column("Span", justify="right", no_wrap=True)
    table.add_column("Hosts")
    table.add_column("Accounts")
    table.add_column("Tactics", justify="right")
    table.add_column("Story", ratio=1, min_width=24)
    for incident in incidents:
        severity = _severity(incident.severity)
        if len(incident.tactics) >= ESCALATE_AT and incident.severity > max(
            d.severity for d in incident.detections
        ):
            severity += " ↑"
        table.add_row(
            incident.id,
            severity,
            incident.first_seen.strftime("%Y-%m-%d %H:%M:%S"),
            _duration(incident.last_seen - incident.first_seen),
            _short_list(sorted({h.split(".")[0] for h in incident.hosts}, key=str.lower)),
            _short_list(incident.users),
            str(len(incident.tactics)),
            escape(short(story(incident), STORY_WIDTH)),
        )
    console.print(table)
    console.print("[dim]↑ raised one level: the incident spans 3 or more ATT&CK tactics[/]")


def _print_incident_level_note(result: ScanResult) -> None:
    level = result.settings.sigma_incident_level
    below = sum(1 for d in result.detections if d.rule.source == "sigma" and d.severity < level)
    if below:
        console.print(
            f"[dim]{below} Sigma detections below {level.label} are listed above but not "
            "used for incidents (--sigma-incident-level)[/]"
        )


def _print_suppressed(result: ScanResult) -> None:
    if result.settings.allowlist is None:
        return
    if not result.suppressed:
        console.print("[dim]Suppressed by allowlist: none[/]")
        return
    table = Table(
        title=f"{len(result.suppressed)} suppressed by allowlist (not in detections or incidents)",
        title_justify="left",
        title_style="dim",
    )
    table.add_column("First seen (UTC)", no_wrap=True)
    table.add_column("Severity")
    table.add_column("Rule", style="cyan", no_wrap=True, overflow="ellipsis", max_width=44)
    table.add_column("Host", no_wrap=True)
    table.add_column("Accounts", overflow="ellipsis", max_width=24)
    table.add_column("Hits", justify="right")
    table.add_column("Allowlist entry", style="green", overflow="fold")
    for item in result.suppressed:
        d = item.detection
        table.add_row(
            d.first_seen.strftime("%Y-%m-%d %H:%M:%S"),
            _severity(d.severity),
            escape(d.rule.label),
            _short_list(sorted({h.split(".")[0] for h in d.hosts}, key=str.lower)),
            _short_list(d.users),
            str(d.occurrences),
            escape(item.entry.name),
        )
    console.print(table)
    entries = {id(s.entry): s.entry for s in result.suppressed}.values()
    for entry in entries:
        console.print(f"[dim]  {escape(entry.name)}: {escape(entry.reason)}[/]")


def _print_timeline(incident: Incident) -> None:
    table = Table(
        title=f"{incident.id} timeline: {incident.severity_reason}",
        title_justify="left",
        caption=f"linked by: {', '.join(incident.links)}",
        caption_justify="left",
    )
    table.add_column("Time (UTC)", no_wrap=True)
    table.add_column("Severity")
    table.add_column("Rule", style="cyan", no_wrap=True, overflow="ellipsis", max_width=44)
    table.add_column("Tactic", no_wrap=True)
    table.add_column("Host")
    table.add_column("Accounts")
    table.add_column("Events", justify="right")
    table.add_column("Details", overflow="fold")
    for d in incident.detections:
        table.add_row(
            d.first_seen.strftime("%Y-%m-%d %H:%M:%S"),
            _severity(d.severity),
            escape(d.rule.label),
            "[dim]preceding activity[/]" if incident.precedes(d) else d.rule.primary_tactic,
            ", ".join(d.hosts),
            _short_list(d.users),
            str(len(d.events)),
            escape(short(d.details, DETAILS_WIDTH)),
        )
    console.print(table)


def _duration(span: timedelta) -> str:
    seconds = int(span.total_seconds())
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h{seconds % 3600 // 60:02d}m"
    return f"{seconds // 86400}d{seconds % 86400 // 3600:02d}h"


def _short_list(items: list[str], limit: int = 3) -> str:
    if len(items) <= limit:
        return ", ".join(items)
    return ", ".join(items[:limit]) + f" +{len(items) - limit}"


def _counter_table(title: str, label: str, rows: list[tuple[str, int]]) -> Table:
    table = Table(title=title, title_justify="left")
    table.add_column(label)
    table.add_column("Events", justify="right")
    for name, count in rows:
        table.add_row(name or "[dim](no channel)[/]", f"{count:,}")
    return table


def _result_dict(
    result: ScanResult, detections: list[Detection], incidents: list[Incident], top: int
) -> dict[str, Any]:
    stats = result.stats
    ids = detection_ids(result.detections)
    # Detections below the severity floor are still listed when a shown incident
    # refers to them, so every detection ID in "incidents" resolves.
    wanted = {id(d) for d in detections} | {id(d) for i in incidents for d in i.detections}
    listed = [d for d in result.detections if id(d) in wanted]
    return {
        "parse": {
            "files_parsed": stats.files_ok,
            "events": stats.events,
            "bad_records": stats.bad_records,
            "skipped_files": [{"path": str(f.path), "error": f.error} for f in stats.files_failed],
        },
        "summary": result.summary.to_dict(top),
        "rules": len(result.rules),
        "detections": [detection_dict(d, ids[id(d)]) for d in listed],
        "incidents": [incident_dict(i, ids) for i in incidents],
        "settings": {
            "incident_window": str(result.settings.incident_window),
            "sigma_incident_level": result.settings.sigma_incident_level.label,
            "allowlist": str(result.settings.allowlist.path)
            if result.settings.allowlist and result.settings.allowlist.path
            else None,
        },
        "suppressed_by_allowlist": [suppressed_dict(s) for s in result.suppressed],
    }


def suppressed_dict(item: Suppressed) -> dict[str, Any]:
    return {
        "allowlist_entry": item.entry.name,
        "allowlist_reason": item.entry.reason,
        **detection_dict(item.detection),
    }


def detection_ids(detections: list[Detection]) -> dict[int, str]:
    """Stable IDs (DET-001, ...) in scan order, so incidents can point at detections."""
    return {id(d): f"DET-{n:03d}" for n, d in enumerate(detections, start=1)}


def incident_dict(incident: Incident, ids: dict[int, str]) -> dict[str, Any]:
    return {
        "id": incident.id,
        "severity": incident.severity.label,
        "severity_reason": incident.severity_reason,
        "first_seen": incident.first_seen.isoformat(),
        "last_seen": incident.last_seen.isoformat(),
        "hosts": incident.hosts,
        "users": incident.users,
        "tactics": incident.tactics,
        "story": story(incident),
        "techniques": [t.id for t in incident.techniques],
        "links": incident.links,
        "event_count": incident.event_count,
        "detections": [ids[id(d)] for d in incident.detections],
        "timeline": [
            {
                "time": d.first_seen.isoformat(),
                "detection": ids[id(d)],
                "rule_id": d.rule.id,
                "source": d.rule.source,
                "severity": d.severity.label,
                "tactic": d.rule.primary_tactic,
                "preceding_activity": incident.precedes(d),
                "hosts": d.hosts,
                "users": d.users,
                "events": len(d.events),
                "details": d.details,
            }
            for d in incident.detections
        ],
    }


def detection_dict(d: Detection, detection_id: str | None = None) -> dict[str, Any]:
    return {
        "id": detection_id,
        "source": d.rule.source,
        "rule_id": d.rule.id,  # the Sigma rule's UUID when the source is "sigma"
        "title": d.rule.title,
        "label": d.rule.label,
        "severity": d.severity.label,
        "techniques": [
            {"id": t.id, "name": t.name, "tactics": list(t.tactics)} for t in d.rule.techniques
        ],
        "first_seen": d.first_seen.isoformat(),
        "last_seen": d.last_seen.isoformat(),
        "hosts": d.hosts,
        "users": d.users,
        "group": d.group,
        "details": d.details,
        "occurrences": d.occurrences,
        "reasons": d.reasons,
        "also_seen_in": d.also_seen_in,
        "events": [
            {
                "timestamp": e.timestamp.isoformat(),
                "event_id": e.event_id,
                "computer": e.computer,
                "record_id": e.record_id,
                "source_file": e.source_file,
            }
            for e in d.events
        ],
    }


if __name__ == "__main__":
    app()
