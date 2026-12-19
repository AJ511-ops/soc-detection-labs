"""Automated regression tests for SSH log parsing."""

import csv
import tempfile
import unittest

from datetime import datetime, timezone
from pathlib import Path

from src.log_parser import (
    parse_csv,
    parse_timestamp,
    validate_event,
)


class TestLogParser(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.path = Path(self.temp_dir.name) / "test.csv"

        self.event = {
            "event_time": "2026-12-16T10:00:10Z",
            "dataset_id": "ssh-synthetic-v1",
            "run_id": "test-run",
            "event_id": "ssh-001",
            "src_ip": "192.0.2.10",
            "dest_host": "lab-a",
            "user": "demo-user",
            "result": "failure",
            "message": "Synthetic SSH authentication event",
        }

    def write_csv(self, rows):
        with self.path.open(
            "w", encoding="utf-8", newline=""
        ) as file:
            writer = csv.DictWriter(
                file,
                fieldnames=list(self.event.keys()),
            )
            writer.writeheader()
            writer.writerows(rows)

    def test_01_valid_event(self):
        result = validate_event(self.event)
        self.assertEqual(result["user"], "demo-user")

    def test_02_utc_timestamp(self):
        result = parse_timestamp("2026-12-16T10:00:10Z")
        self.assertEqual(result.tzinfo, timezone.utc)

    def test_03_timezone_conversion(self):
        result = parse_timestamp(
            "2026-12-16T15:30:10+05:30"
        )
        expected = datetime(
            2026, 12, 16, 10, 0, 10,
            tzinfo=timezone.utc
        )
        self.assertEqual(result, expected)

    def test_04_missing_timezone(self):
        with self.assertRaises(ValueError):
            parse_timestamp("2026-12-16T10:00:10")

    def test_05_invalid_timestamp(self):
        with self.assertRaises(ValueError):
            parse_timestamp("invalid-timestamp")

    def test_06_invalid_ip(self):
        self.event["src_ip"] = "999.999.999.999"
        with self.assertRaises(ValueError):
            validate_event(self.event)

    def test_07_valid_ipv6(self):
        self.event["src_ip"] = "2001:db8::1"
        result = validate_event(self.event)
        self.assertEqual(result["src_ip"], "2001:db8::1")

    def test_08_empty_username(self):
        self.event["user"] = ""
        with self.assertRaises(ValueError):
            validate_event(self.event)

    def test_09_missing_event_id(self):
        del self.event["event_id"]
        with self.assertRaises(ValueError):
            validate_event(self.event)

    def test_10_invalid_result(self):
        self.event["result"] = "unknown"
        with self.assertRaises(ValueError):
            validate_event(self.event)

    def test_11_case_normalization(self):
        self.event["result"] = "SUCCESS"
        result = validate_event(self.event)
        self.assertEqual(result["result"], "success")

    def test_12_whitespace_handling(self):
        self.event["user"] = "  demo-user  "
        result = validate_event(self.event)
        self.assertEqual(result["user"], "demo-user")

    def test_13_empty_csv(self):
        self.path.write_text("", encoding="utf-8")
        with self.assertRaises(ValueError):
            parse_csv(self.path)

    def test_14_missing_columns(self):
        self.path.write_text(
            "user,result\ndemo-user,failure\n",
            encoding="utf-8",
        )
        with self.assertRaises(ValueError):
            parse_csv(self.path)

    def test_15_duplicate_headers(self):
        headers = list(self.event.keys()) + ["user"]
        self.path.write_text(
            ",".join(headers) + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            ValueError, "Duplicate CSV column"
        ):
            parse_csv(self.path)

    def test_16_mixed_valid_invalid_rows(self):
        invalid = dict(self.event)
        invalid["src_ip"] = "invalid-ip"

        self.write_csv([self.event, invalid])

        events, errors = parse_csv(self.path)

        self.assertEqual(len(events), 1)
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]["line"], 3)

    def test_17_chronological_sorting(self):
        later = dict(self.event)
        later["event_id"] = "ssh-002"
        later["event_time"] = "2026-12-16T10:05:10Z"

        self.write_csv([later, self.event])

        events, errors = parse_csv(self.path)

        self.assertFalse(errors)
        self.assertEqual(events[0]["event_id"], "ssh-001")
        self.assertEqual(events[1]["event_id"], "ssh-002")

    def test_18_extra_csv_columns(self):
        self.write_csv([self.event])

        with self.path.open("a", encoding="utf-8") as file:
            file.write(
                ",".join(self.event.values()) + ",extra\n"
            )

        events, errors = parse_csv(self.path)

        self.assertEqual(len(events), 1)
        self.assertEqual(len(errors), 1)
        self.assertIn("extra CSV columns", errors[0]["reason"])

    def test_19_whitespace_only_field(self):
        self.event["user"] = "   "
        with self.assertRaises(ValueError):
            validate_event(self.event)

    def test_20_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            parse_csv(self.path)


if __name__ == "__main__":
    unittest.main()
