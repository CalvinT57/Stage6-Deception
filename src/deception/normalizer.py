"""Normalize Stage 6 honeypot events into a stable schema."""

from typing import Any


class NormalizationError(ValueError):
    """Raised when a raw event cannot be normalized."""


def _required_string(event: dict[str, Any], *names: str) -> str:
    for name in names:
        value = event.get(name)
        if isinstance(value, str) and value:
            return value

    joined = "/".join(names)
    raise NormalizationError(f"Event is missing {joined}")


def normalize_event(
    event: dict[str, Any],
    *,
    source_file: str,
    source_line: int,
) -> dict[str, Any]:
    """Convert replay schema versions 1 and 2 into one common structure."""

    if source_line < 1:
        raise NormalizationError("source_line must be at least 1")

    source_schema = str(event.get("schema_version", ""))

    if source_schema not in {"1", "2"}:
        raise NormalizationError(
            f"Unsupported schema_version: {source_schema!r}"
        )

    event_id = _required_string(event, "event_id")
    sensor_time = _required_string(event, "sensor_time", "time")
    protocol = _required_string(event, "protocol")
    source_ip = _required_string(event, "source_ip", "src")
    action = _required_string(event, "action")

    return {
        "schema_version": "1.0",
        "source_schema_version": source_schema,
        "event_id": event_id,
        "sensor_time": sensor_time,
        "protocol": protocol,
        "source_ip": source_ip,
        "source_port": event.get("source_port"),
        "destination_port": event.get("destination_port"),
        "connection_id": event.get("connection_id"),
        "action": action,
        "username": event.get("username"),
        "credential_fingerprint": event.get("credential_fingerprint"),
        "command": event.get("command"),
        "payload_sha256": event.get("payload_sha256"),
        "bytes": event.get("bytes"),
        "marker": event.get("marker"),
        "raw_locator": {
            "file": source_file,
            "line": source_line,
            "event_id": event_id,
        },
    }
