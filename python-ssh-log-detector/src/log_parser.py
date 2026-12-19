"""Parse and validate synthetic SSH authentication logs."""

import csv
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path


REQUIRED_FIELDS = {
    "event_time",
    "dataset_id",
    "run_id",
    "event_id",
    "src_ip",
    "dest_host",
    "user",
    "result",
    "message",
}

VALID_RESULTS = {"failure", "success"}


def parse_timestamp(value):
    """Convert a timezone-aware timestamp to UTC."""

    timestamp = datetime.fromisoformat(value)

    if timestamp.tzinfo is None:
        raise ValueError("Timestamp has no timezone")

    return timestamp.astimezone(timezone.utc)


def validate_event(row):
    """Validate and normalize one authentication event."""

    if None in row:
        raise ValueError("Unexpected extra CSV columns")

    for field in sorted(REQUIRED_FIELDS):
        if not row.get(field) or not row[field].strip():
            raise ValueError(f"Missing or empty field: {field}")

    event = {
        field: value.strip() if value is not None else ""
        for field, value in row.items()
    }

    event["event_time"] = parse_timestamp(event["event_time"])
    event["src_ip"] = str(ip_address(event["src_ip"]))
    event["result"] = event["result"].lower()

    if event["result"] not in VALID_RESULTS:
        raise ValueError("Invalid authentication result")

    return event


def parse_csv(file_path):
    """Return validated events and rejected record details."""

    path = Path(file_path)
    events = []
    errors = []

    with path.open(
        "r", encoding="utf-8-sig", newline=""
    ) as file:

        reader = csv.DictReader(file, strict=True)

        if not reader.fieldnames:
            raise ValueError("Missing CSV header")

        if len(reader.fieldnames) != len(set(reader.fieldnames)):
            raise ValueError("Duplicate CSV column names")

        missing = REQUIRED_FIELDS - set(reader.fieldnames)

        if missing:
            raise ValueError(
                f"Missing required columns: {sorted(missing)}"
            )

        for row in reader:
            try:
                events.append(validate_event(row))

            except ValueError as error:
                errors.append({
                    "file": path.name,
                    "line": reader.line_num,
                    "reason": str(error),
                })

    events.sort(
        key=lambda event: (
            event["event_time"],
            event["event_id"],
        )
    )

    return events, errors
