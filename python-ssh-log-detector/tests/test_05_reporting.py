"""Regression tests for report integrity and CSV safety."""

import csv
import json
import tempfile
import unittest

from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.reporting import (
    DETECTION_FIELDS,
    CORRELATION_FIELDS,
    format_timestamp,
    json_serializer,
    csv_value,
    write_csv,
    write_json,
    generate_reports,
)


class TestReporting(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.output = Path(self.temp_dir.name) / "reports"

        self.timestamp = datetime(
            2026, 12, 16, 10, 0, 10,
            tzinfo=timezone.utc,
        )

        self.detection = {
            "alert_name": "SSH Brute Force Detection",
            "severity": "HIGH",
            "dataset_id": "ssh-synthetic-v1",
            "run_id": "test-run-01",
            "src_ip": "192.0.2.10",
            "dest_host": "lab-a",
            "user": "demo-user",
            "event_id": "ssh-005",
            "failed_attempts": 5,
            "first_failure": self.timestamp,
            "last_failure": self.timestamp + timedelta(seconds=240),
            "duration_seconds": 240,
        }

        self.correlation = {
            "alert_name": "SSH Success After Repeated Failures",
            "dataset_id": "ssh-synthetic-v1",
            "run_id": "test-run-01",
            "src_ip": "192.0.2.10",
            "dest_host": "lab-a",
            "user": "demo-user",
            "failure_event_id": "ssh-005",
            "success_event_id": "ssh-006",
            "failed_attempts": 5,
            "first_failure": self.timestamp,
            "last_failure": self.timestamp + timedelta(seconds=240),
            "success_time": self.timestamp + timedelta(seconds=250),
            "gap_seconds": 10,
            "investigation_status": "REVIEW REQUIRED",
        }

        self.summary = {
            "unique_events": 6,
            "brute_force_detections": 1,
            "success_correlations": 1,
            "timezone": "UTC",
        }

    def generate(self):
        generate_reports(
            self.output,
            [self.detection],
            [self.correlation],
            self.summary,
        )

    def read_csv(self, filename):
        with (self.output / filename).open(
            encoding="utf-8", newline=""
        ) as file:
            return list(csv.DictReader(file))

    def test_01_utc_format(self):
        self.assertEqual(
            format_timestamp(self.timestamp),
            "2026-12-16T10:00:10Z",
        )

    def test_02_timezone_conversion(self):
        local = datetime.fromisoformat(
            "2026-12-16T15:30:10+05:30"
        )

        self.assertEqual(
            format_timestamp(local),
            "2026-12-16T10:00:10Z",
        )

    def test_03_naive_timestamp_rejected(self):
        with self.assertRaises(ValueError):
            format_timestamp(datetime(2026, 12, 16))

    def test_04_json_datetime_serialization(self):
        self.assertEqual(
            json_serializer(self.timestamp),
            "2026-12-16T10:00:10Z",
        )

    def test_05_unsupported_json_type(self):
        with self.assertRaises(TypeError):
            json_serializer(object())

    def test_06_output_directory_creation(self):
        self.assertFalse(self.output.exists())
        self.generate()
        self.assertTrue(self.output.is_dir())

    def test_07_all_report_files_created(self):
        self.generate()

        expected = {
            "brute_force_detections.csv",
            "success_correlations.csv",
            "detection_report.json",
            "analysis_summary.json",
        }

        actual = {p.name for p in self.output.iterdir()}

        self.assertEqual(actual, expected)

    def test_08_detection_csv_headers(self):
        self.generate()

        with (self.output / "brute_force_detections.csv").open(
            encoding="utf-8", newline=""
        ) as file:
            reader = csv.DictReader(file)
            self.assertEqual(reader.fieldnames, DETECTION_FIELDS)

    def test_09_correlation_csv_headers(self):
        self.generate()

        with (self.output / "success_correlations.csv").open(
            encoding="utf-8", newline=""
        ) as file:
            reader = csv.DictReader(file)
            self.assertEqual(reader.fieldnames, CORRELATION_FIELDS)

    def test_10_detection_csv_values(self):
        self.generate()

        rows = self.read_csv("brute_force_detections.csv")

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["src_ip"], "192.0.2.10")
        self.assertEqual(rows[0]["failed_attempts"], "5")
        self.assertEqual(rows[0]["duration_seconds"], "240")
        self.assertEqual(rows[0]["severity"], "HIGH")

    def test_11_correlation_csv_values(self):
        self.generate()

        rows = self.read_csv("success_correlations.csv")

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["gap_seconds"], "10")
        self.assertEqual(
            rows[0]["investigation_status"],
            "REVIEW REQUIRED",
        )

    def test_12_summary_json_integrity(self):
        self.generate()

        data = json.loads(
            (self.output / "analysis_summary.json").read_text(
                encoding="utf-8"
            )
        )

        self.assertEqual(data, self.summary)

    def test_13_combined_json_integrity(self):
        self.generate()

        data = json.loads(
            (self.output / "detection_report.json").read_text(
                encoding="utf-8"
            )
        )

        self.assertEqual(data["summary"], self.summary)
        self.assertEqual(len(data["brute_force_detections"]), 1)
        self.assertEqual(len(data["success_correlations"]), 1)

        self.assertEqual(
            data["success_correlations"][0]["success_time"],
            "2026-12-16T10:04:20Z",
        )

    def test_14_empty_reports(self):
        generate_reports(self.output, [], [], {})

        self.assertEqual(
            self.read_csv("brute_force_detections.csv"), []
        )

        self.assertEqual(
            self.read_csv("success_correlations.csv"), []
        )

        data = json.loads(
            (self.output / "detection_report.json").read_text()
        )

        self.assertEqual(data["brute_force_detections"], [])
        self.assertEqual(data["success_correlations"], [])

    def test_15_csv_formula_prefixes(self):
        for value in ("=1+1", "+123", "-123", "@value"):
            with self.subTest(value=value):
                self.assertEqual(csv_value(value), "'" + value)

    def test_16_csv_leading_whitespace(self):
        for value in ("  =1+1", "  +123", "  @value"):
            with self.subTest(value=value):
                self.assertEqual(csv_value(value), "'" + value)

    def test_17_csv_control_characters(self):
        for value in ("\ttest", "\rtest", "\ntest"):
            with self.subTest(value=value):
                self.assertEqual(csv_value(value), "'" + value)

    def test_18_normal_values_unchanged(self):
        for value in ("demo-user", "192.0.2.10", "lab-a", 5, 10.5):
            with self.subTest(value=value):
                self.assertEqual(csv_value(value), value)

    def test_19_csv_escaping(self):
        self.detection["user"] = 'demo,"user"'
        self.generate()

        rows = self.read_csv("brute_force_detections.csv")

        self.assertEqual(rows[0]["user"], 'demo,"user"')

    def test_20_unicode_preservation(self):
        self.detection["user"] = "ഉദാഹരണം"
        self.generate()

        rows = self.read_csv("brute_force_detections.csv")

        self.assertEqual(rows[0]["user"], "ഉദാഹരണം")

    def test_21_csv_and_json_value_handling(self):
        self.detection["user"] = "=1+1"
        self.generate()

        rows = self.read_csv("brute_force_detections.csv")

        data = json.loads(
            (self.output / "detection_report.json").read_text()
        )

        self.assertEqual(rows[0]["user"], "'=1+1")
        self.assertEqual(
            data["brute_force_detections"][0]["user"],
            "=1+1",
        )

    def test_22_nonfinite_json_rejected(self):
        path = Path(self.temp_dir.name) / "invalid.json"

        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    write_json(path, {"value": value})

    def test_23_missing_report_field(self):
        path = Path(self.temp_dir.name) / "invalid.csv"

        del self.detection["src_ip"]

        with self.assertRaises(KeyError):
            write_csv(
                path,
                [self.detection],
                DETECTION_FIELDS,
            )

    def test_24_repeatable_report_generation(self):
        self.generate()

        first = {
            p.name: p.read_bytes()
            for p in self.output.iterdir()
        }

        self.generate()

        second = {
            p.name: p.read_bytes()
            for p in self.output.iterdir()
        }

        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
