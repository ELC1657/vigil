from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from tests.conftest import FakeParser, as_item, load_fixture
from vigil.parsing import FileStats, ParseStats, fetch_raw, find_evtx_files, read_file, read_path
from vigil.parsing import reader as reader_mod


def _fake(monkeypatch: pytest.MonkeyPatch, items: list) -> None:
    monkeypatch.setattr(reader_mod, "_open", lambda _path: FakeParser(items))


def test_find_files_in_folder(tmp_path: Path):
    (tmp_path / "a.evtx").write_bytes(b"")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "B.EVTX").write_bytes(b"")
    (tmp_path / "notes.txt").write_text("x")
    names = [p.name for p in find_evtx_files(tmp_path)]
    assert names == ["a.evtx", "B.EVTX"]


def test_find_files_missing_path(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        find_evtx_files(tmp_path / "nope")


@pytest.mark.parametrize("content", [b"", os.urandom(4096), b"ElfFile\x00" + b"\x00" * 100])
def test_broken_file_is_skipped_not_raised(tmp_path: Path, content: bytes):
    path = tmp_path / "broken.evtx"
    path.write_bytes(content)
    stats = FileStats(path=path)
    assert list(read_file(path, stats)) == []
    assert not stats.ok
    assert stats.error


def test_bad_records_are_counted_and_skipped(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    good = load_fixture("security_4624_network")
    _fake(
        monkeypatch,
        [
            as_item(good, 1),
            RuntimeWarning("Skipping EVTX data: Failed to parse chunk number 1"),
            {"event_record_id": 2, "data": "{not json"},
            as_item({"Event": {"System": {}}}, 3),  # parses, but no envelope
            as_item(good, 4),
        ],
    )
    path = tmp_path / "x.evtx"
    path.write_bytes(b"")
    stats = FileStats(path=path)
    events = list(read_file(path, stats))
    assert len(events) == 2
    assert stats.events == 2
    assert stats.bad_records == 3
    assert stats.ok
    assert all(e.raw is None for e in events)
    assert events[0].source_file == str(path)


def test_batches_larger_than_one(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(reader_mod, "_BATCH", 3)
    good = load_fixture("sysmon_1_process")
    _fake(monkeypatch, [as_item(good, i) for i in range(10)])
    path = tmp_path / "x.evtx"
    path.write_bytes(b"")
    assert len(list(read_file(path))) == 10


def test_read_path_mixes_good_and_broken(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    good = load_fixture("security_1102_cleared")
    (tmp_path / "good.evtx").write_bytes(b"")
    (tmp_path / "bad.evtx").write_bytes(b"")

    def fake_open(path: Path) -> FakeParser:
        if path.name == "bad.evtx":
            raise RuntimeError("Invalid EVTX file header magic")
        return FakeParser([as_item(good, 7)])

    monkeypatch.setattr(reader_mod, "_open", fake_open)
    stats = ParseStats()
    progress: list[tuple[str, int, int]] = []
    events = list(
        read_path(tmp_path, stats, progress=lambda f, d, t: progress.append((f.path.name, d, t)))
    )
    assert len(events) == 1
    assert stats.files_ok == 1
    assert [f.path.name for f in stats.files_failed] == ["bad.evtx"]
    assert progress == [("bad.evtx", 1, 2), ("good.evtx", 2, 2)]


def test_fetch_raw_matches_system_record_id_not_header_id(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    # Exported logs renumber the record *header* ID from 1, while System/EventRecordID
    # keeps the original value (4624 fixture: 1001, 1102 fixture: 1002).
    a, b = load_fixture("security_4624_network"), load_fixture("security_1102_cleared")
    _fake(monkeypatch, [as_item(a, 1), as_item(b, 2)])
    assert fetch_raw(tmp_path / "x.evtx", [1002, 9999]) == {1002: b}
    assert fetch_raw(tmp_path / "x.evtx", [2]) == {}


def test_fetch_raw_on_broken_file(tmp_path: Path):
    path = tmp_path / "broken.evtx"
    path.write_bytes(b"garbage")
    assert fetch_raw(path, [1]) == {}


# --------------------------------------------------------------- real samples (optional)


@pytest.mark.samples
def test_real_samples_parse(samples_dir: Path):
    stats = ParseStats()
    count = 0
    for event in read_path(samples_dir, stats):
        count += 1
        assert event.timestamp.tzinfo is not None
    assert count > 30_000
    assert stats.files_failed == []


@pytest.mark.samples
def test_real_file_with_corrupt_chunks_recovers(samples_dir: Path, tmp_path: Path):
    source = samples_dir / "Lateral Movement" / "LM_5145_Remote_FileCopy.evtx"
    damaged = tmp_path / "damaged.evtx"
    shutil.copy(source, damaged)
    data = bytearray(damaged.read_bytes())
    for offset in range(70_000, 200_000, 997):  # scribble over the first chunks
        data[offset] = 0xFF
    damaged.write_bytes(bytes(data))

    clean = sum(1 for _ in read_file(source))
    stats = FileStats(path=damaged)
    recovered = sum(1 for _ in read_file(damaged, stats))
    assert 0 < recovered < clean
    assert stats.bad_records > 0
    assert stats.ok


@pytest.mark.samples
def test_real_fetch_raw_round_trip(samples_dir: Path):
    source = samples_dir / "Command and Control" / "DE_RDP_Tunnel_5156.evtx"
    events = list(read_file(source))
    target = events[len(events) // 2]
    assert target.record_id is not None
    raw = fetch_raw(source, [target.record_id])[target.record_id]
    assert raw["Event"]["System"]["EventRecordID"] == target.record_id
