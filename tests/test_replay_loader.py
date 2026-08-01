import json
from pathlib import Path

import pytest

from src.deception.replay_loader import ReplayFormatError, iter_events


def write_jsonl(path: Path, records: list[dict]) -> None:
    with path.open("w", encoding="utf-8") as stream:
        for record in records:
            stream.write(json.dumps(record) + "\n")


def test_iter_events_reads_valid_jsonl(tmp_path: Path) -> None:
    replay = tmp_path / "sample.jsonl"

    records = [
        {
            "schema_version": "1",
            "event_id": "event-001",
            "sensor_time": "2026-07-01T00:00:00Z",
            "protocol": "ssh",
            "source_ip": "203.0.113.10",
        },
        {
            "schema_version": "2",
            "event_id": "event-002",
            "sensor_time": "2026-07-01T00:00:01Z",
            "protocol": "telnet",
            "source_ip": "203.0.113.11",
        },
    ]

    write_jsonl(replay, records)

    assert list(iter_events(replay)) == records


def test_iter_events_rejects_invalid_json(tmp_path: Path) -> None:
    replay = tmp_path / "broken.jsonl"
    replay.write_text('{"event_id": "good"}\n{"event_id":\n', encoding="utf-8")

    with pytest.raises(ReplayFormatError, match="line 2"):
        list(iter_events(replay))


def test_iter_events_rejects_blank_lines(tmp_path: Path) -> None:
    replay = tmp_path / "blank.jsonl"
    replay.write_text('{"event_id": "event-001"}\n\n', encoding="utf-8")

    with pytest.raises(ReplayFormatError, match="Blank line 2"):
        list(iter_events(replay))


def test_iter_events_rejects_missing_file(tmp_path: Path) -> None:
    missing = tmp_path / "missing.jsonl"

    with pytest.raises(FileNotFoundError):
        list(iter_events(missing))