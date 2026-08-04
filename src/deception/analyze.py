"""Generate Stage 6 analysis reports from normalized honeypot events."""

from collections import Counter, defaultdict
import ipaddress
import json
from pathlib import Path
from typing import Any, Iterator


INPUT_PATH = Path("replay/derived/normalized-events.jsonl")
REPORTS_DIR = Path("reports")
SUBMISSION_DIR = Path("submission")


def read_events(path: Path) -> Iterator[dict[str, Any]]:
    """Stream normalized JSONL events one record at a time."""

    with path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid normalized JSON on line {line_number}"
                ) from exc

            if not isinstance(event, dict):
                raise ValueError(
                    f"Expected JSON object on line {line_number}"
                )

            yield event


def write_json(path: Path, data: Any) -> None:
    """Write deterministic, readable JSON output."""

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(data, indent=2, sort_keys=True),
        encoding="utf-8",
    )


def infrastructure_cluster(source_ip: str) -> str:
    """Group IPv4 sources by /24 and IPv6 sources by /64."""

    try:
        address = ipaddress.ip_address(source_ip)
    except ValueError:
        return "invalid-address"

    prefix_length = 24 if address.version == 4 else 64

    return str(
        ipaddress.ip_network(
            f"{address}/{prefix_length}",
            strict=False,
        )
    )
def analyze_events(path: Path = INPUT_PATH) -> dict[str, Any]:
    """Analyze normalized events and build report-ready structures."""

    action_counts: Counter[str] = Counter()
    protocol_counts: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    username_counts: Counter[str] = Counter()
    credential_counts: Counter[str] = Counter()
    payload_counts: Counter[str] = Counter()

    cluster_protocols: dict[str, Counter[str]] = defaultdict(Counter)
    connection_events: dict[str, list[dict[str, Any]]] = defaultdict(list)

    total_events = 0

    for event in read_events(path):
        total_events += 1

        action = str(event.get("action", "unknown"))
        protocol = str(event.get("protocol", "unknown"))
        source_ip = str(event.get("source_ip", "unknown"))

        action_counts[action] += 1
        protocol_counts[protocol] += 1
        source_counts[source_ip] += 1

        username = event.get("username")
        if isinstance(username, str) and username:
            username_counts[username] += 1

        credential = event.get("credential_fingerprint")
        if isinstance(credential, str) and credential:
            credential_counts[credential] += 1

        payload_hash = event.get("payload_sha256")
        if isinstance(payload_hash, str) and payload_hash:
            payload_counts[payload_hash] += 1

        cluster = infrastructure_cluster(source_ip)
        cluster_protocols[cluster][protocol] += 1

        connection_id = event.get("connection_id")
        if isinstance(connection_id, str) and connection_id:
            connection_events[connection_id].append(event)

    cluster_report = []

    for cluster, protocols in cluster_protocols.items():
        cluster_report.append(
            {
                "cluster": cluster,
                "event_count": sum(protocols.values()),
                "protocols": dict(protocols),
            }
        )

    cluster_report.sort(
        key=lambda item: item["event_count"],
        reverse=True,
    )

    command_sessions = []

    for connection_id, events in connection_events.items():
        ordered = sorted(
            events,
            key=lambda item: (
                str(item.get("sensor_time", "")),
                str(item.get("event_id", "")),
            ),
        )

        commands = [
            str(event["command"])
            for event in ordered
            if isinstance(event.get("command"), str)
            and event["command"]
        ]

        payloads = [
            str(event["payload_sha256"])
            for event in ordered
            if isinstance(event.get("payload_sha256"), str)
            and event["payload_sha256"]
        ]

        actions = [str(event.get("action", "unknown")) for event in ordered]

        if commands or payloads or "auth_success" in actions:
            command_sessions.append(
                {
                    "connection_id": connection_id,
                    "source_ip": ordered[0].get("source_ip"),
                    "protocol": ordered[0].get("protocol"),
                    "actions": actions,
                    "commands": commands,
                    "payload_hashes": payloads,
                    "event_ids": [
                        event.get("event_id")
                        for event in ordered
                    ],
                    "raw_locators": [
                        event.get("raw_locator")
                        for event in ordered
                    ],
                }
            )

    return {
        "summary": {
            "marker": "UBI-A6-SHARED-B1",
            "total_events": total_events,
            "action_counts": dict(action_counts),
            "protocol_counts": dict(protocol_counts),
            "unique_source_ips": len(source_counts),
            "unique_payload_hashes": len(payload_counts),
            "unique_credential_fingerprints": len(credential_counts),
            "successful_connection_records": len(command_sessions),
            "top_source_ips": source_counts.most_common(25),
            "top_usernames": username_counts.most_common(25),
        },
        "credentials": {
            "usernames": username_counts.most_common(),
            "credential_fingerprints": credential_counts.most_common(),
        },
        "payloads": payload_counts.most_common(),
        "clusters": cluster_report,
        "command_sessions": command_sessions,
        "top_sources": source_counts.most_common(25),
    }
def build_stix_bundle(results: dict[str, Any]) -> dict[str, Any]:
    """Build deterministic STIX 2.1 indicators from observed evidence."""

    from uuid import NAMESPACE_URL, uuid5

    created = "2026-07-01T00:00:00.000Z"
    objects = []

    for source_ip, count in results["top_sources"]:
        indicator_id = uuid5(
            NAMESPACE_URL,
            f"stage6-ip-{source_ip}",
        )

        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{indicator_id}",
                "created": created,
                "modified": created,
                "name": f"Observed honeypot source {source_ip}",
                "description": (
                    f"Observed in {count} normalized replay events. "
                    "This is context, not actor attribution."
                ),
                "indicator_types": ["malicious-activity"],
                "pattern": f"[ipv4-addr:value = '{source_ip}']",
                "pattern_type": "stix",
                "valid_from": created,
            }
        )

    for payload_hash, count in results["payloads"]:
        indicator_id = uuid5(
            NAMESPACE_URL,
            f"stage6-sha256-{payload_hash}",
        )

        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{indicator_id}",
                "created": created,
                "modified": created,
                "name": "Observed honeypot payload SHA-256",
                "description": (
                    f"Observed in {count} normalized replay events."
                ),
                "indicator_types": ["malicious-activity"],
                "pattern": (
                    "[file:hashes.'SHA-256' = "
                    f"'{payload_hash}']"
                ),
                "pattern_type": "stix",
                "valid_from": created,
            }
        )

    bundle_id = uuid5(
        NAMESPACE_URL,
        "stage6-honeypot-stix-bundle",
    )

    return {
        "type": "bundle",
        "id": f"bundle--{bundle_id}",
        "objects": objects,
    }


def write_reports(results: dict[str, Any]) -> None:
    """Write required machine-readable analysis outputs."""

    write_json(
        REPORTS_DIR / "analysis-summary.json",
        results["summary"],
    )
    write_json(
        REPORTS_DIR / "credential-analysis.json",
        results["credentials"],
    )
    write_json(
        REPORTS_DIR / "payload-hashes.json",
        results["payloads"],
    )
    write_json(
        REPORTS_DIR / "infrastructure-clusters.json",
        results["clusters"],
    )
    write_json(
        REPORTS_DIR / "command-session-analysis.json",
        results["command_sessions"][:25],
    )
    write_json(
        SUBMISSION_DIR / "stix-bundle.json",
        build_stix_bundle(results),
    )


def main() -> None:
    results = analyze_events()
    write_reports(results)

    summary = results["summary"]

    print(f"Analyzed events: {summary['total_events']}")
    print(f"Unique source IPs: {summary['unique_source_ips']}")
    print(
        "Unique payload hashes: "
        f"{summary['unique_payload_hashes']}"
    )
    print(
        "Successful connection records: "
        f"{summary['successful_connection_records']}"
    )
    print("Reports written to: reports/")
    print("STIX bundle written to: submission/stix-bundle.json")


if __name__ == "__main__":
    main()