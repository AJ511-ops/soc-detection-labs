"""Correlate successful SSH logins with repeated failures."""

from .detector import authentication_key
from .rolling_detector import detect_brute_force


def correlate_success_after_failures(
    events,
    threshold=5,
    window_seconds=300,
    correlation_seconds=300,
):
    """Find successful logins after qualifying failure sequences."""

    if type(correlation_seconds) is not int or correlation_seconds < 1:
        raise ValueError(
            "Correlation window must be a positive integer"
        )

    ordered_events = sorted(
        events,
        key=lambda event: (
            event["event_time"],
            event["event_id"],
        ),
    )

    detections = detect_brute_force(
        ordered_events,
        threshold=threshold,
        window_seconds=window_seconds,
    )

    qualifying_failures = {
        (authentication_key(d), d["event_id"]): d
        for d in detections
    }

    latest_detection = {}
    correlations = []

    for event in ordered_events:

        group = authentication_key(event)
        identity = (group, event["event_id"])

        if event["result"] == "failure":

            if identity in qualifying_failures:
                latest_detection[group] = qualifying_failures[identity]

            continue

        if event["result"] != "success":
            continue

        detection = latest_detection.get(group)

        if detection is None:
            continue

        gap = (
            event["event_time"] - detection["last_failure"]
        ).total_seconds()

        if not 0 < gap <= correlation_seconds:
            continue

        correlations.append({
            "alert_name": "SSH Success After Repeated Failures",
            "dataset_id": event["dataset_id"],
            "run_id": event["run_id"],
            "src_ip": event["src_ip"],
            "dest_host": event["dest_host"],
            "user": event["user"],
            "failure_event_id": detection["event_id"],
            "success_event_id": event["event_id"],
            "failed_attempts": detection["failed_attempts"],
            "first_failure": detection["first_failure"],
            "last_failure": detection["last_failure"],
            "success_time": event["event_time"],
            "gap_seconds": gap,
            "investigation_status": "REVIEW REQUIRED",
        })

    return correlations
