"""Session reconstruction for honeypot replay events."""

from collections import defaultdict
from datetime import datetime
from typing import Any, Iterable


class SessionizationError(ValueError):
    """Raised when an event cannot be safely sessionized."""


def _event_time(event: dict[str, Any]) -> str:
    """Return the event timestamp using either supported field name."""
    timestamp = event.get("sensor_time") or event.get("time")

    if not isinstance(timestamp, str) or not timestamp:
        raise SessionizationError("Event is missing time/sensor_time")

    return timestamp


def _source_ip(event: dict[str, Any]) -> str:
    """Return the source address using replay or fixture field names."""
    source = event.get("source_ip") or event.get("src")

    if not isinstance(source, str) or not source:
        raise SessionizationError("Event is missing source_ip/src")

    return source


def _sort_key(event: dict[str, Any]) -> tuple[datetime, str]:
    """Create a deterministic chronological sorting key."""
    raw_time = _event_time(event)

    try:
        parsed_time = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SessionizationError(
            f"Invalid event timestamp: {raw_time}"
        ) from exc

    event_id = str(event.get("event_id", ""))
    return parsed_time, event_id


def reconstruct_sessions(
    events: Iterable[dict[str, Any]],
) -> list[list[dict[str, Any]]]:
    """Sort events and divide reconnects into distinct sessions."""

    ordered_events = sorted(events, key=_sort_key)

    active: dict[tuple[str, str], list[dict[str, Any]]] = {}
    completed: list[list[dict[str, Any]]] = []

    for event in ordered_events:
        protocol = event.get("protocol")
        action = event.get("action")

        if not isinstance(protocol, str) or not protocol:
            raise SessionizationError("Event is missing protocol")

        if not isinstance(action, str) or not action:
            raise SessionizationError("Event is missing action")

        key = (_source_ip(event), protocol)

        if action == "connect":
            previous = active.pop(key, None)

            if previous:
                completed.append(previous)

            active[key] = [event]
            continue

        current = active.get(key)

        if current is None:
            raise SessionizationError(
                f"Event action '{action}' occurred before connect for {key}"
            )

        current.append(event)

        if action == "disconnect":
            completed.append(active.pop(key))

    # Preserve incomplete sessions rather than silently discarding evidence.
    completed.extend(active.values())

    return sorted(completed, key=lambda session: _sort_key(session[0]))


def summarize_fixture(events: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Return the exact summary shape required by public fixtures."""

    sessions = reconstruct_sessions(events)

    ordered_events = [
        event
        for session in sessions
        for event in session
    ]

    protocols = {
        str(event["protocol"])
        for event in ordered_events
    }

    if len(protocols) != 1:
        raise SessionizationError(
            f"Expected one protocol, found: {sorted(protocols)}"
        )

    return {
        "ordered_event_ids": [
            str(event["event_id"])
            for event in ordered_events
        ],
        "protocol": protocols.pop(),
        "session_count": len(sessions),
    }