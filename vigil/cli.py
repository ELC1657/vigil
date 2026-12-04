"""Headless command line: `vigil scan`, later `vigil report` and `vigil tui`."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.logging import RichHandler
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn
from rich.table import Table

from vigil import __version__
from vigil.parsing import EventSummary, FileStats, ParseStats, find_evtx_files, read_path

app = typer.Typer(
    help="Vigil: hunt for attacker activity in offline Windows .evtx logs.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()
err_console = Console(stderr=True)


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
    json_out: Annotated[
        Path | None, typer.Option("--json", help="Also write the summary as JSON to this file.")
    ] = None,
    top: Annotated[int, typer.Option(help="Rows to show in the top-N tables.")] = 15,
) -> None:
    """Parse logs and print a summary of what was loaded."""
    try:
        total_files = len(find_evtx_files(path))
    except FileNotFoundError:
        err_console.print(f"[red]No such file or folder:[/] {path}")
        raise typer.Exit(1) from None
    if total_files == 0:
        err_console.print(f"[yellow]No .evtx files found in[/] {path}")
        raise typer.Exit(1)

    stats = ParseStats()
    summary = EventSummary()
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

        for event in read_path(path, stats, progress=on_file):
            summary.add(event)

    _print_summary(stats, summary, top)

    if json_out is not None:
        payload = {"parse": _parse_dict(stats), "summary": summary.to_dict(top)}
        json_out.write_text(json.dumps(payload, indent=2))
        err_console.print(f"[green]wrote[/] {json_out}")


# --------------------------------------------------------------------------- output


def _print_summary(stats: ParseStats, summary: EventSummary, top: int) -> None:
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

    console.print(_counter_table("Channels", "Channel", summary.channels.most_common(top)))
    console.print(_counter_table("Hosts", "Computer", summary.hosts.most_common(top)))

    ids = Table(title="Top event IDs", title_justify="left")
    ids.add_column("Event ID", justify="right", style="cyan")
    ids.add_column("Channel")
    ids.add_column("Count", justify="right")
    for (channel, event_id), count in summary.event_ids.most_common(top):
        ids.add_row(str(event_id), channel, f"{count:,}")
    console.print(ids)

    if failed:
        bad = Table(title="Skipped files", title_justify="left", title_style="yellow")
        bad.add_column("File")
        bad.add_column("Reason", style="dim")
        for f in failed:
            bad.add_row(str(f.path), f.error or "")
        console.print(bad)


def _counter_table(title: str, label: str, rows: list[tuple[str, int]]) -> Table:
    table = Table(title=title, title_justify="left")
    table.add_column(label)
    table.add_column("Events", justify="right")
    for name, count in rows:
        table.add_row(name or "[dim](no channel)[/]", f"{count:,}")
    return table


def _parse_dict(stats: ParseStats) -> dict[str, object]:
    return {
        "files_parsed": stats.files_ok,
        "events": stats.events,
        "bad_records": stats.bad_records,
        "skipped_files": [{"path": str(f.path), "error": f.error} for f in stats.files_failed],
    }


if __name__ == "__main__":
    app()
