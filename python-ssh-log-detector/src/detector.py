"""SSH authentication detection and correlation engine."""

from collections import defaultdict


def authentication_key(event):
    """Identify an independent authentication group."""

    return (
        event["dataset_id"],
        event["run_id"],
        event["src_ip"],
        event["dest_host"],
        event["user"],
    )


def event_key(event):
    """Identify an authentication event within its group."""

    return authentication_key(event) + (event["event_id"],)


def deduplicate_events(events):
    """Remove exact duplicates and quarantine conflicting IDs."""

    groups = defaultdict(list)

    for event in events:
        groups[event_key(event)].append(event)

    unique_events = []
    duplicate_events = []
    conflicts = []

    for key, records in groups.items():
        first = records[0]

        if any(record != first for record in records[1:]):
            conflicts.append({
                "key": key,
                "records": records,
            })
            continue

        unique_events.append(first)
        duplicate_events.extend(records[1:])

    unique_events.sort(
        key=lambda event: (
            event["event_time"],
            event["event_id"],
        )
    )

    return unique_events, duplicate_events, conflicts
