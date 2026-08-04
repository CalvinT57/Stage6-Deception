import json

import pytest

from src.deception.ingest import ingest_replay
from src.deception.normalizer import NormalizationError, normalize_event


def sample_event(version="2"):
    return {
        "schema_version": version,
        "event_id": "evt-1",
        "sensor_time": "2026-07-01T00:00:00Z",
        "protocol": "ssh",
        "source_ip": "203.0.113.10",
        "action": "connect",
    }


def test_normalize_event():
    result = normalize_event(
        sample_event(),
        source_file="sample.jsonl",
        source_line=7,
    )

    assert result["schema_version"] == "1.0"
    assert result["raw_locator"]["line"] == 7


def test_unknown_schema():
    with pytest.raises(NormalizationError):
        normalize_event(
            sample_event("99"),
            source_file="sample.jsonl",
            source_line=1,
        )


def test_ingest(tmp_path):
    source = tmp_path / "input.jsonl"
    output = tmp_path / "output.jsonl"

    source.write_text(
        json.dumps(sample_event("1")) + "\n",
        encoding="utf-8",
    )

    assert ingest_replay(source, output) == 1
    result = json.loads(output.read_text(encoding="utf-8"))
    assert result["event_id"] == "evt-1"