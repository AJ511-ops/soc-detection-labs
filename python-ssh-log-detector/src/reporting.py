"""Export SSH detection results to CSV and JSON reports."""

import csv
import json
from datetime import datetime, timezone
from pathlib import Path


DETECTION_FIELDS = [
    "alert_name",
    "severity",
    "dataset_id",
    "run_id",
    "src_ip",
    "dest_host",
    "user",
    "event_id",
    "failed_attempts",
    "first_failure",
    "last_failure",
    "duration_seconds",
]

CORRELATION_FIELDS = [
    "alert_name",
    "dataset_id",
    "run_id",
    "src_ip",
    "dest_host",
    "user",
    "failure_event_id",
    "success_event_id",
    "failed_attempts",
    "first_failure",
    "last_failure",
    "success_time",
    "gap_seconds",
    "investigation_status",
]


def format_timestamp(value):
    """Convert timezone-aware timestamps to UTC ISO 8601."""

    if value.utcoffset() is None:
        raise ValueError("Timezone-aware timestamp required")

    return value.astimezone(timezone.utc).isoformat().replace(
        "+00:00", "Z"
    )


def json_serializer(value):
    """Serialize datetime objects for JSON reports."""

    if isinstance(value, datetime):
        return format_timestamp(value)

    raise TypeError(f"Unsupported type: {type(value).__name__}")


def csv_value(value):
    """Format timestamps and reduce spreadsheet formula risk."""

    if isinstance(value, datetime):
        return format_timestamp(value)

    if isinstance(value, str):
        if value.lstrip().startswith(("=", "+", "-", "@")):
            return "'" + value

        if value.startswith(("\t", "\r", "\n")):
            return "'" + value

    return value


def write_csv(path, records, fields):
    """Write a CSV report with a consistent header."""

    with path.open("w", encoding="utf-8", newline="") as file:

        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        for record in records:
            writer.writerow({
                field: csv_value(record[field])
                for field in fields
            })


def write_json(path, data):
    """Write a formatted JSON report."""

    with path.open("w", encoding="utf-8") as file:

        json.dump(
            data,
            file,
            indent=4,
            ensure_ascii=False,
            default=json_serializer,
            allow_nan=False,
        )

        file.write("\n")


def generate_reports(
    output_dir,
    detections,
    correlations,
    summary,
):
    """Generate all four analysis reports."""

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    write_csv(
        output_dir / "brute_force_detections.csv",
        detections,
        DETECTION_FIELDS,
    )

    write_csv(
        output_dir / "success_correlations.csv",
        correlations,
        CORRELATION_FIELDS,
    )

    combined_report = {
        "summary": summary,
        "brute_force_detections": detections,
        "success_correlations": correlations,
    }

    write_json(
        output_dir / "detection_report.json",
        combined_report,
    )

    write_json(
        output_dir / "analysis_summary.json",
        summary,
    )
