"""Detect suspected horizontal TCP port scans in Zeek logs."""

from collections import defaultdict, deque, Counter
from pathlib import Path

from .vertical_scan import read_connections


def detect_horizontal_scan(events, threshold=10, window_seconds=60):
    """Identify threshold crossings for distinct destination hosts."""

    if type(threshold) is not int or threshold < 1:
        raise ValueError("Threshold must be a positive integer")

    if type(window_seconds) is not int or window_seconds < 1:
        raise ValueError("Window must be a positive integer")

    windows = defaultdict(deque)
    host_counts = defaultdict(Counter)
    detections = []

    ordered_events = sorted(
        events,
        key=lambda event: (event["ts"], event["uid"])
    )

    for event in ordered_events:

        if event["proto"] != "tcp":
            continue

        if event["conn_state"] != "S0":
            continue

        key = (
            event["id.orig_h"],
            event["id.resp_p"],
        )

        timestamp = event["ts"]
        destination = event["id.resp_h"]

        window = windows[key]
        counts = host_counts[key]

        while window and timestamp - window[0][0] >= window_seconds:
            _, expired_host = window.popleft()

            counts[expired_host] -= 1

            if counts[expired_host] == 0:
                del counts[expired_host]

        previous_count = len(counts)

        window.append((timestamp, destination))
        counts[destination] += 1

        if previous_count < threshold <= len(counts):
            detections.append({
                "alert_name": "Suspected Horizontal Port Scan",
                "severity": "MEDIUM",
                "src_ip": key[0],
                "dest_port": key[1],
                "protocol": "tcp",
                "connection_state": "S0",
                "unique_hosts": len(counts),
                "destination_hosts": sorted(counts),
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
    results = detect_horizontal_scan(events)

    print("\n===== HORIZONTAL PORT SCAN DETECTION =====")
    print("Unique connections analyzed:", len(events))
    print("Total detections:", len(results))

    for number, detection in enumerate(results, 1):
        print(f"\n--- DETECTION {number} ---")

        for field, value in detection.items():
            print(f"{field}: {value}")
