import json
from pathlib import Path

import pytest

from src.deception.sessionizer import (
    SessionizationError,
    summarize_fixture,
)


FIXTURE_PATH = Path("tests/fixtures/public-fixtures.json")


def load_public_fixtures() -> list[dict]:
    data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    return data["fixtures"]


@pytest.mark.parametrize(
    "fixture",
    load_public_fixtures(),
    ids=lambda fixture: fixture["case_id"],
)
def test_all_public_session_fixtures(fixture: dict) -> None:
    actual = summarize_fixture(fixture["input"])

    assert actual == fixture["expected"]


@pytest.mark.parametrize(
    "fixture",
    load_public_fixtures(),
    ids=lambda fixture: f"{fixture['case_id']}-reversed",
)
def test_public_fixtures_survive_reversed_input(fixture: dict) -> None:
    actual = summarize_fixture(reversed(fixture["input"]))

    assert actual == fixture["expected"]


def test_sessionizer_rejects_event_before_connect() -> None:
    events = [
        {
            "event_id": "orphan-1",
            "time": "2026-07-13T10:00:01Z",
            "src": "198.51.100.50",
            "protocol": "ssh",
            "action": "auth_fail",
        }
    ]

    with pytest.raises(SessionizationError, match="before connect"):
        summarize_fixture(events)


def test_sessionizer_rejects_invalid_timestamp() -> None:
    events = [
        {
            "event_id": "bad-time-1",
            "time": "not-a-time",
            "src": "198.51.100.50",
            "protocol": "ssh",
            "action": "connect",
        }
    ]

    with pytest.raises(SessionizationError, match="Invalid event timestamp"):
        summarize_fixture(events)