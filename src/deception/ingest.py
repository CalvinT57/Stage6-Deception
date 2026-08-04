"""Command-line replay ingest."""

import argparse
import json
from pathlib import Path

from src.deception.normalizer import normalize_event
from src.deception.replay_loader import iter_events


def ingest_replay(input_path: Path, output_path: Path) -> int:
    output_path.parent.mkdir(parents=True, exist_ok=True)

    count = 0

    with output_path.open("w", encoding="utf-8") as outfile:
        for line_number, event in enumerate(
            iter_events(input_path),
            start=1,
        ):
            normalized = normalize_event(
                event,
                source_file=str(input_path),
                source_line=line_number,
            )

            outfile.write(json.dumps(normalized))
            outfile.write("\n")

            count += 1

    return count


def main() -> None:
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--input",
        type=Path,
        default=Path("replay/raw/honeypot-replay.jsonl"),
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("replay/derived/normalized-events.jsonl"),
    )

    args = parser.parse_args()

    total = ingest_replay(args.input, args.output)

    print(f"Normalized events: {total}")
    print(f"Output: {args.output}")


if __name__ == "__main__":
    main()
