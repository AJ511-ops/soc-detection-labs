"""Detect suspected vertical TCP port scans in Zeek connection logs."""

from collections import defaultdict, deque, Counter
from pathlib import Path
import subprocess


def read_connections(path):
    """Extract connection fields using zeek-cut."""

    fields = [
        "ts",
        "uid",
        "id.orig_h",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "conn_state",
    ]

    with Path(path).open("rb") as file:
        result = subprocess.run(
            ["/opt/zeek/bin/zeek-cut", *fields],
            stdin=file,
            capture_output=True,
            text=True,
            check=True,
        )

    events = []
    seen = {}

    for line in result.stdout.splitlines():
        if not line.strip():
            continue

        values = line.split("\t")

        if len(values) != len(fields):
            raise ValueError("Invalid connection record")

        event = dict(zip(fields, values))

        event["ts"] = float(event["ts"])
        event["id.resp_p"] = int(event["id.resp_p"])

        uid = event["uid"]

        if uid in seen:
            if seen[uid] != event:
                raise ValueError(f"Conflicting UID: {uid}")
            continue

        seen[uid] = event
        events.append(event)

    return sorted(events, key=lambda e: (e["ts"], e["uid"]))


def detect_vertical_scan(events, threshold=10, window_seconds=60):
    """Identify threshold crossings for distinct destination ports."""

    if type(threshold) is not int or threshold < 1:
        raise ValueError("Threshold must be a positive integer")

    if type(window_seconds) is not int or window_seconds < 1:
        raise ValueError("Window must be a positive integer")

    windows = defaultdict(deque)
    port_counts = defaultdict(Counter)
    detections = []

    for event in sorted(events, key=lambda e: (e["ts"], e["uid"])):

        if event["proto"] != "tcp":
            continue

        if event["conn_state"] != "S0":
            continue

        key = (
            event["id.orig_h"],
            event["id.resp_h"],
        )

        timestamp = event["ts"]
        port = event["id.resp_p"]

        window = windows[key]
        counts = port_counts[key]

        while window and timestamp - window[0][0] >= window_seconds:
            _, expired_port = window.popleft()

            counts[expired_port] -= 1

            if counts[expired_port] == 0:
                del counts[expired_port]

        previous_count = len(counts)

        window.append((timestamp, port))
        counts[port] += 1

        if previous_count < threshold <= len(counts):
            detections.append({
                "alert_name": "Suspected Vertical Port Scan",
                "severity": "MEDIUM",
                "src_ip": key[0],
                "dest_ip": key[1],
                "protocol": "tcp",
                "connection_state": "S0",
                "unique_ports": len(counts),
                "destination_ports": sorted(counts),
                "connection_count": len(window),
                "first_seen": window[0][0],
                "last_seen": timestamp,
                "duration_seconds": timestamp - window[0][0],
                "threshold": threshold,
                "window_seconds": window_seconds,
            })

    return detections


if __name__ == "__main__":
    dataset = (
        Path(__file__).resolve().parent.parent
        / "datasets"
        / "synthetic_conn.tsv"
    )

    events = read_connections(dataset)
    results = detect_vertical_scan(events)

    print("\n===== VERTICAL PORT SCAN DETECTION =====")
    print("Unique connections analyzed:", len(events))
    print("Total detections:", len(results))

    for number, detection in enumerate(results, 1):
        print(f"\n--- DETECTION {number} ---")

        for field, value in detection.items():
            print(f"{field}: {value}")
