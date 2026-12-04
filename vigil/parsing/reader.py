"""Read .evtx files from disk and stream normalised Events.

Error handling, decided from how the `evtx` parser behaves on damaged input:

* Empty files and files that are not EVTX at all fail when they are opened.
  The file is logged, recorded in ParseStats and skipped.
* Corrupt chunks in the middle of a file: with ``skip_errors=True`` the parser
  warns (RuntimeWarning) and moves on to the next chunk. Without it, the parser
  keeps raising on the same chunk and the rest of the file is lost. Vigil uses skip
  mode and counts the warnings as bad records.
* Truncated files just end early; the records before the cut are returned.
* A record that parses but has no usable envelope (time, event ID) is counted
  as bad and skipped.

Nothing in here raises for bad input. One broken file never stops a scan.
"""

from __future__ import annotations

import json
import logging
import re
import warnings
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from evtx import PyEvtxParser

from vigil.models import Event
from vigil.parsing.normalise import NormaliseError, normalise

log = logging.getLogger(__name__)

# Records pulled per batch. Warnings are captured per batch rather than around the
# whole generator, because a `catch_warnings` block must not stay open across `yield`.
_BATCH = 2000


@dataclass(slots=True)
class FileStats:
    path: Path
    size: int = 0
    events: int = 0
    bad_records: int = 0
    error: str | None = None  # set when the file could not be read at all

    @property
    def ok(self) -> bool:
        return self.error is None


@dataclass(slots=True)
class ParseStats:
    files: list[FileStats] = field(default_factory=list)

    @property
    def files_ok(self) -> int:
        return sum(1 for f in self.files if f.ok)

    @property
    def files_failed(self) -> list[FileStats]:
        return [f for f in self.files if not f.ok]

    @property
    def events(self) -> int:
        return sum(f.events for f in self.files)

    @property
    def bad_records(self) -> int:
        return sum(f.bad_records for f in self.files)


# Called after each file finishes: (file stats, files done, files total).
ProgressCallback = Callable[[FileStats, int, int], None]


def find_evtx_files(path: Path) -> list[Path]:
    """A single file is returned as-is; a folder is searched recursively for *.evtx."""
    if path.is_file():
        return [path]
    if path.is_dir():
        return sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() == ".evtx")
    raise FileNotFoundError(path)


def read_path(
    path: Path,
    stats: ParseStats | None = None,
    progress: ProgressCallback | None = None,
    keep_raw: bool = False,
) -> Iterator[Event]:
    """Stream Events from a file or folder. Fills ``stats`` as it goes.

    ``keep_raw`` attaches the full record to each Event. The detection engine
    uses it and then drops raw from every event that did not match a rule.
    """
    stats = stats if stats is not None else ParseStats()
    files = find_evtx_files(path)
    for done, file in enumerate(files, start=1):
        file_stats = FileStats(path=file)
        stats.files.append(file_stats)
        yield from read_file(file, file_stats, keep_raw=keep_raw)
        if progress is not None:
            progress(file_stats, done, len(files))


def read_file(
    path: Path, stats: FileStats | None = None, keep_raw: bool = False
) -> Iterator[Event]:
    """Stream Events from one .evtx file without ever raising on bad data."""
    stats = stats if stats is not None else FileStats(path=path)
    try:
        stats.size = path.stat().st_size
        records = iter(_open(path).records_json())
    except (OSError, RuntimeError) as exc:
        stats.error = _short(exc)
        log.warning("skipping %s: %s", path, stats.error)
        return

    source = str(path)
    while True:
        batch, finished = _next_batch(records, stats)
        for item in batch:
            event = _to_event(item, source, stats, keep_raw)
            if event is not None:
                stats.events += 1
                yield event
        if finished:
            break

    if stats.bad_records:
        log.warning("%s: skipped %d unreadable record(s)", path, stats.bad_records)


def fetch_raw(path: Path, record_ids: Iterable[int]) -> dict[int, dict[str, Any]]:
    """Re-read full records from ``path`` for the given EventRecordIDs.

    Events normally do not keep their raw JSON (memory), so the detail view uses
    this. EVTX has no index by record ID, so it is one sequential pass over the
    file; ask for all the IDs you need from a file in one call.
    """
    wanted = set(record_ids)
    found: dict[int, dict[str, Any]] = {}
    if not wanted:
        return found
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            for item in _open(path).records_json():
                # Match on System/EventRecordID (what Event.record_id holds), NOT the
                # parser's item["event_record_id"]: that is the record *header* ID, which
                # exported logs renumber from 1 and so does not match.
                match = _RECORD_ID.search(item.get("data", ""))
                if match is None or int(match.group(1)) not in wanted:
                    continue
                record = json.loads(item["data"])
                rid = _int(record["Event"]["System"].get("EventRecordID"))
                if rid in wanted:
                    found[rid] = record
                    if len(found) == len(wanted):
                        break
    except (OSError, RuntimeError, ValueError) as exc:
        log.warning("could not re-read %s: %s", path, _short(exc))
    return found


# --------------------------------------------------------------------------- internals


# Cheap pre-filter so fetch_raw only json-decodes candidate records.
_RECORD_ID = re.compile(r'"EventRecordID":\s*(\d+)')


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _open(path: Path) -> Any:
    return PyEvtxParser(str(path), skip_errors=True, indent=False)


def _next_batch(
    records: Iterator[dict[str, Any]], stats: FileStats
) -> tuple[list[dict[str, Any]], bool]:
    batch: list[dict[str, Any]] = []
    finished = False
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        try:
            for _ in range(_BATCH):
                batch.append(next(records))
        except StopIteration:
            finished = True
        except (OSError, RuntimeError) as exc:  # should not happen in skip mode; be safe
            stats.bad_records += 1
            log.warning("%s: stopped reading: %s", stats.path, _short(exc))
            finished = True
    for warning in caught:
        if issubclass(warning.category, RuntimeWarning):
            stats.bad_records += 1
            log.debug("%s: %s", stats.path, warning.message)
    return batch, finished


def _to_event(
    item: dict[str, Any], source: str, stats: FileStats, keep_raw: bool = False
) -> Event | None:
    try:
        return normalise(json.loads(item["data"]), source_file=source, keep_raw=keep_raw)
    except (KeyError, TypeError, ValueError, NormaliseError) as exc:
        stats.bad_records += 1
        log.debug("%s record %s: %s", source, item.get("event_record_id"), exc)
        return None


def _short(exc: BaseException) -> str:
    text = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
    return text if len(text) <= 160 else text[:157] + "..."
