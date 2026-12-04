"""Headless command line: `vigil scan` and `vigil rules`; `report` and `tui` come later."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.logging import RichHandler
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn
from rich.table import Table

from vigil import __version__
from vigil.models import Detection, Severity
from vigil.parsing import FileStats, find_evtx_files
from vigil.parsing.notable import NOTABLE_EVENTS
from vigil.rules import BUILTIN_DIR, Rule, load_rules
from vigil.scan import ScanResult, run_scan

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

RulesOption = Annotated[
    list[Path] | None,
    typer.Option("--rules", "-r", help="Extra rule file or folder (repeatable)."),
]
NoBuiltinOption = Annotated[
    bool, typer.Option("--no-builtin", help="Do not load the built-in rules.")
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
) -> None:
    """Parse logs, run the detection rules and print what was found."""
    try:
        floor = Severity.parse(min_severity)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from None
    loaded = _load_rules_or_exit(rules, no_builtin)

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

        result = run_scan(path, loaded, progress=on_file)

    shown = result.at_least(floor)
    _print_summary(result, top)
    _print_detections(shown, len(loaded), floor)

    if json_out is not None:
        json_out.write_text(json.dumps(_result_dict(result, shown, top), indent=2))
        err_console.print(f"[green]wrote[/] {json_out}")


@app.command("rules")
def rules_command(
    rules: RulesOption = None,
    no_builtin: NoBuiltinOption = False,
) -> None:
    """List the loaded rules, or show why a rule file is invalid."""
    loaded = _load_rules_or_exit(rules, no_builtin)
    table = Table(title=f"{len(loaded)} rules", title_justify="left")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Severity")
    table.add_column("Type")
    table.add_column("ATT&CK", no_wrap=True)
    table.add_column("Title")
    for rule in sorted(loaded, key=lambda r: (-r.severity, r.id)):
        table.add_row(
            rule.id,
            _severity(rule.severity),
            rule.kind,
            ", ".join(t.id for t in rule.techniques),
            rule.title,
        )
    console.print(table)


# --------------------------------------------------------------------------- helpers


def _load_rules_or_exit(extra: list[Path] | None, no_builtin: bool) -> list[Rule]:
    paths = ([] if no_builtin else [BUILTIN_DIR]) + list(extra or [])
    if not paths:
        err_console.print("[red]No rules: --no-builtin given without --rules[/]")
        raise typer.Exit(2)
    loaded, errors = load_rules(paths)
    if errors:
        # A broken rule must not be silently skipped: you would think you are covered.
        for error in errors:
            err_console.print(f"[red]rule error:[/] {error}")
        raise typer.Exit(2)
    return loaded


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
    table.add_column("Severity")
    table.add_column("Rule", style="cyan", no_wrap=True)
    table.add_column("ATT&CK", no_wrap=True)
    table.add_column("Host")
    table.add_column("Accounts")
    table.add_column("Events", justify="right")
    for d in detections:
        table.add_row(
            d.first_seen.strftime("%Y-%m-%d %H:%M:%S"),
            _severity(d.severity),
            d.rule.id,
            ", ".join(t.id for t in d.rule.techniques),
            ", ".join(d.hosts),
            _short_list(d.users),
            str(len(d.events)),
        )
    console.print(table)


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


def _result_dict(result: ScanResult, detections: list[Detection], top: int) -> dict[str, Any]:
    stats = result.stats
    return {
        "parse": {
            "files_parsed": stats.files_ok,
            "events": stats.events,
            "bad_records": stats.bad_records,
            "skipped_files": [{"path": str(f.path), "error": f.error} for f in stats.files_failed],
        },
        "summary": result.summary.to_dict(top),
        "rules": len(result.rules),
        "detections": [detection_dict(d) for d in detections],
    }


def detection_dict(d: Detection) -> dict[str, Any]:
    return {
        "rule_id": d.rule.id,
        "title": d.rule.title,
        "severity": d.severity.label,
        "techniques": [
            {"id": t.id, "name": t.name, "tactics": list(t.tactics)} for t in d.rule.techniques
        ],
        "first_seen": d.first_seen.isoformat(),
        "last_seen": d.last_seen.isoformat(),
        "hosts": d.hosts,
        "users": d.users,
        "group": d.group,
        "reasons": d.reasons,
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
