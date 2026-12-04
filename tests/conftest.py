from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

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
