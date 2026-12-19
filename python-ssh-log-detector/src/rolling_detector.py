"""Rolling-window SSH brute-force detection."""

from collections import defaultdict, deque
from datetime import timedelta

from .detector import authentication_key


def detect_brute_force(
    events,
    threshold=5,
    window_seconds=300,
):
    """Detect repeated failures in deduplicated SSH events."""

    if type(threshold) is not int or threshold < 1:
        raise ValueError("Threshold must be a positive integer")

    if type(window_seconds) is not int or window_seconds < 1:
        raise ValueError("Window must be a positive integer")

    window = timedelta(seconds=window_seconds)

    windows = defaultdict(deque)
    detections = []

    ordered_events = sorted(
        events,
        key=lambda event: (
            event["event_time"],
            event["event_id"],
        ),
    )

    for event in ordered_events:

        if event["result"] != "failure":
            continue

        key = authentication_key(event)
        current_time = event["event_time"]
        failures = windows[key]

        while failures and current_time - failures[0] >= window:
            failures.popleft()

        failures.append(current_time)

        if len(failures) >= threshold:

            first_failure = failures[0]
            duration = current_time - first_failure

            detections.append({
                "alert_name": "SSH Brute Force Detection",
                "severity": "HIGH",
                "dataset_id": event["dataset_id"],
                "run_id": event["run_id"],
                "src_ip": event["src_ip"],
                "dest_host": event["dest_host"],
                "user": event["user"],
                "event_id": event["event_id"],
                "failed_attempts": len(failures),
                "first_failure": first_failure,
                "last_failure": current_time,
                "duration_seconds": duration.total_seconds(),
            })

    return detections
