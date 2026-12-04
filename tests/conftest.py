from __future__ import annotations

import itertools
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from vigil.models import Event
from vigil.parsing import normalise

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLES = Path(__file__).parent.parent / "samples" / "EVTX-ATTACK-SAMPLES"


def load_fixture(name: str) -> dict[str, Any]:
    """A synthetic record shaped exactly like the `evtx` package's JSON output."""
    return json.loads((FIXTURES / f"{name}.json").read_text())


class FakeParser:
    """Stands in for evtx.PyEvtxParser so reader edge cases can be tested without real files.

    ``items`` is what records_json() produces: a dict like the real one
    ({"event_record_id": ..., "data": "<json string>"}), or a Warning instance,
    which is emitted the way skip_errors mode reports a corrupt chunk.
    """

    def __init__(self, items: list[Any]) -> None:
        self.items = items

    def records_json(self):
        import warnings

        for item in self.items:
            if isinstance(item, Warning):
                warnings.warn(item, stacklevel=1)
                continue
            yield item


def as_item(record: dict[str, Any], record_id: int = 1) -> dict[str, Any]:
    return {"event_record_id": record_id, "timestamp": "", "data": json.dumps(record)}


@pytest.fixture
def samples_dir() -> Path:
    if not SAMPLES.is_dir():
        pytest.skip("sample datasets not downloaded (python scripts/get_samples.py)")
    return SAMPLES


_BASE_TIME = datetime(2024, 3, 10, 9, 0, 0, tzinfo=UTC)
_record_ids = itertools.count(1000)


def make_record(
    event_id: int,
    channel: str = "Security",
    seconds: float = 0,
    computer: str = "DC01.corp.local",
    record_id: int | None = None,
    provider: str = "Test-Provider",
    **event_data: Any,
) -> dict[str, Any]:
    """Build an evtx-shaped record. ``seconds`` is an offset from a fixed base time.

    Each record gets its own EventRecordID unless one is given, because the
    engine treats two records with the same host, channel, ID and time as one
    event found in two files.
    """
    if record_id is None:
        record_id = next(_record_ids)
    ts = _BASE_TIME + timedelta(seconds=seconds)
    return {
        "Event": {
            "System": {
                "Provider": {"#attributes": {"Name": provider}},
                "EventID": event_id,
                "TimeCreated": {
                    "#attributes": {"SystemTime": ts.isoformat().replace("+00:00", "Z")}
                },
                "EventRecordID": record_id,
                "Channel": channel,
                "Computer": computer,
            },
            "EventData": event_data,
        }
    }


def make_event(
    event_id: int,
    channel: str = "Security",
    seconds: float = 0,
    provider: str = "Test-Provider",
    computer: str = "DC01.corp.local",
    **event_data: Any,
) -> Event:
    """A normalised Event built through the real normaliser, so tests use real field mapping."""
    record = make_record(
        event_id, channel, seconds, computer=computer, provider=provider, **event_data
    )
    return normalise(record, source_file="test.evtx", keep_raw=True)
