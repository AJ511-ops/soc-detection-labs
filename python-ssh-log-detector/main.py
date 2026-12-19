"""SSH authentication log detector command-line interface."""

import argparse
import csv
import sys

from collections import Counter
from pathlib import Path

from src.log_parser import parse_csv
from src.detector import deduplicate_events
from src.rolling_detector import detect_brute_force
from src.correlation import correlate_success_after_failures
from src.reporting import generate_reports


def positive_integer(value):
    """Validate positive integer arguments."""

    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(
            "Expected an integer"
        ) from error

    if number < 1:
        raise argparse.ArgumentTypeError(
            "Value must be greater than zero"
        )

    return number


def parse_arguments():
    """Read command-line arguments."""

    parser = argparse.ArgumentParser(
        description=(
            "Detect SSH brute-force activity and "
            "successful logins following repeated failures."
        )
    )

    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Input CSV file or directory containing CSV files",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("reports"),
        help="Output directory (default: reports)",
    )

    parser.add_argument(
        "--threshold",
        type=positive_integer,
        default=5,
        help="Minimum unique failures (default: 5)",
    )

    parser.add_argument(
        "--window",
        type=positive_integer,
        default=300,
        help="Rolling detection window in seconds (default: 300)",
    )

    parser.add_argument(
        "--correlation-window",
        type=positive_integer,
        default=300,
        help="Success correlation window in seconds (default: 300)",
    )

    return parser.parse_args()


def discover_files(path):
    """Find supported CSV input files."""

    if path.is_file():
        if path.suffix.lower() != ".csv":
            raise ValueError("Input file must be a CSV file")

        return [path]

    if path.is_dir():
        files = sorted(
            file for file in path.iterdir()
            if file.is_file() and file.suffix.lower() == ".csv"
        )

        if not files:
            raise ValueError("No CSV files found")

        return files

    raise FileNotFoundError(f"Input path does not exist: {path}")


def main():
    """Execute the complete detection pipeline."""

    args = parse_arguments()

    try:
        files = discover_files(args.input)

        output = args.output.resolve()

        if any(file.resolve().parent == output for file in files):
            raise ValueError(
                "Input and output directories must be different"
            )

        all_events = []
        all_errors = []

        print("\n=== SSH AUTHENTICATION LOG DETECTOR ===")

        for file in files:
            events, errors = parse_csv(file)

            all_events.extend(events)
            all_errors.extend(errors)

            print(f"\nProcessing: {file.name}")
            print(f"Valid events: {len(events)}")
            print(f"Rejected events: {len(errors)}")

        if not all_events:
            raise ValueError("No valid authentication events found")

        unique, duplicates, conflicts = deduplicate_events(
            all_events
        )

        if not unique:
            raise ValueError("No usable unique events remain")

        detections = detect_brute_force(
            unique,
            threshold=args.threshold,
            window_seconds=args.window,
        )

        correlations = correlate_success_after_failures(
            unique,
            threshold=args.threshold,
            window_seconds=args.window,
            correlation_seconds=args.correlation_window,
        )

        counts = Counter(
            event["result"] for event in unique
        )

        summary = {
            "datasets_processed": len(files),
            "raw_events": len(all_events) + len(all_errors),
            "valid_events": len(all_events),
            "unique_events": len(unique),
            "duplicate_events": len(duplicates),
            "rejected_events": len(all_errors),
            "conflicting_groups": len(conflicts),
            "unique_failures": counts["failure"],
            "unique_successes": counts["success"],
            "brute_force_detections": len(detections),
            "success_correlations": len(correlations),
            "failure_threshold": args.threshold,
            "detection_window_seconds": args.window,
            "correlation_window_seconds": args.correlation_window,
            "timezone": "UTC",
        }

        generate_reports(
            output,
            detections,
            correlations,
            summary,
        )

        print("\n=== ANALYSIS SUMMARY ===")

        for field, value in summary.items():
            print(f"{field}: {value}")

        if all_errors:
            print("\nWARNING: Rejected records detected")

            for error in all_errors:
                print(
                    f"{error['file']} "
                    f"line {error['line']}: "
                    f"{error['reason']}"
                )

        if conflicts:
            print(
                f"\nWARNING: {len(conflicts)} conflicting "
                "event groups excluded"
            )

        print(f"\nReports saved to: {args.output}")

        if all_errors or conflicts:
            print("ANALYSIS COMPLETED WITH WARNINGS")
            return 2

        print("ANALYSIS COMPLETED SUCCESSFULLY")
        return 0

    except (OSError, ValueError, csv.Error, OverflowError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
