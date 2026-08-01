"""Streaming loader for Stage 6 honeypot JSONL replay evidence."""

from collections.abc import Iterator
import json
from pathlib import Path
from typing import Any


class ReplayFormatError(ValueError):
    """Raised when the replay contains malformed or unexpected JSONL data."""


def iter_events(replay_file: str | Path) -> Iterator[dict[str, Any]]:
    """Yield replay events one record at a time.

    The function streams the JSONL file instead of loading the complete
    dataset into memory. This keeps processing efficient for large replay
    files and reports malformed evidence with its exact line number.
    """

    path = Path(replay_file)

    if not path.is_file():
        raise FileNotFoundError(f"Replay file does not exist: {path}")

    with path.open("r", encoding="utf-8") as stream:
        for line_number, raw_line in enumerate(stream, start=1):
            line = raw_line.strip()

            if not line:
                raise ReplayFormatError(f"Blank line {line_number} in {path}")

            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ReplayFormatError(
                    f"Invalid JSON on line {line_number} in {path}: {exc.msg}"
                ) from exc

            if not isinstance(event, dict):
                raise ReplayFormatError(
                    f"Expected a JSON object on line {line_number} in {path}"
                )

            yield event