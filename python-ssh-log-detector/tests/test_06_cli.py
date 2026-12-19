"""Regression tests for the command-line interface."""

import csv
import json
import subprocess
import sys
import tempfile
import unittest

from pathlib import Path


class TestCLI(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.root = Path(self.temp_dir.name)
        self.input_dir = self.root / "input"
        self.input_dir.mkdir()

        self.output = self.root / "reports"
        self.file = self.input_dir / "events.csv"

        self.main = (
            Path(__file__).resolve().parents[1] / "main.py"
        )

        self.fields = [
            "event_time",
            "dataset_id",
            "run_id",
            "event_id",
            "src_ip",
            "dest_host",
            "user",
            "result",
            "message",
        ]

    def event(self, number, result="failure"):
        return {
            "event_time": f"2026-12-16T10:00:{number:02d}Z",
            "dataset_id": "ssh-synthetic-v1",
            "run_id": "test-run",
            "event_id": f"ssh-{number:03d}",
            "src_ip": "192.0.2.10",
            "dest_host": "lab-a",
            "user": "demo-user",
            "result": result,
            "message": "Synthetic SSH event",
        }

    def write_events(self, events, path=None):
        path = path or self.file

        with path.open(
            "w", encoding="utf-8", newline=""
        ) as file:
            writer = csv.DictWriter(
                file, fieldnames=self.fields
            )
            writer.writeheader()
            writer.writerows(events)

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(self.main), *map(str, args)],
            capture_output=True,
            text=True,
            timeout=15,
            cwd=self.root,
        )

    def analyze(self, *args):
        return self.run_cli(
            "--input", self.input_dir,
            "--output", self.output,
            *args,
        )

    def summary(self):
        return json.loads(
            (self.output / "analysis_summary.json").read_text(
                encoding="utf-8"
            )
        )

    def test_01_help_menu(self):
        result = self.run_cli("--help")

        self.assertEqual(result.returncode, 0)
        self.assertIn("--input", result.stdout)
        self.assertIn("--threshold", result.stdout)
        self.assertIn("--correlation-window", result.stdout)

    def test_02_missing_required_input(self):
        result = self.run_cli()

        self.assertEqual(result.returncode, 2)
        self.assertIn("--input", result.stderr)

    def test_03_nonexistent_input(self):
        result = self.run_cli(
            "--input", self.root / "missing.csv"
        )

        self.assertEqual(result.returncode, 1)
        self.assertIn("does not exist", result.stderr)

    def test_04_unsupported_file(self):
        path = self.root / "events.txt"
        path.write_text("test", encoding="utf-8")

        result = self.run_cli("--input", path)

        self.assertEqual(result.returncode, 1)
        self.assertIn("CSV", result.stderr)

    def test_05_empty_directory(self):
        result = self.analyze()

        self.assertEqual(result.returncode, 1)
        self.assertIn("No CSV files", result.stderr)

    def test_06_empty_csv(self):
        self.file.write_text("", encoding="utf-8")

        result = self.analyze()

        self.assertEqual(result.returncode, 1)
        self.assertIn("Missing CSV header", result.stderr)

    def test_07_invalid_headers(self):
        self.file.write_text(
            "user,result\ndemo-user,failure\n",
            encoding="utf-8",
        )

        result = self.analyze()

        self.assertEqual(result.returncode, 1)
        self.assertIn("Missing required columns", result.stderr)

    def test_08_single_csv_input(self):
        self.write_events([self.event(1)])

        result = self.run_cli(
            "--input", self.file,
            "--output", self.output,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.summary()["unique_events"], 1)

    def test_09_multiple_csv_files(self):
        self.write_events([self.event(1)])

        self.write_events(
            [self.event(2)],
            self.input_dir / "second.csv",
        )

        result = self.analyze()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.summary()["datasets_processed"], 2)
        self.assertEqual(self.summary()["unique_events"], 2)

    def test_10_default_detection(self):
        self.write_events([
            self.event(i) for i in range(1, 6)
        ])

        result = self.analyze()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.summary()["brute_force_detections"], 1
        )

    def test_11_custom_threshold(self):
        self.write_events([
            self.event(i) for i in range(1, 4)
        ])

        result = self.analyze("--threshold", 3)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.summary()["failure_threshold"], 3)
        self.assertEqual(
            self.summary()["brute_force_detections"], 1
        )

    def test_12_custom_detection_window(self):
        self.write_events([
            self.event(i) for i in range(1, 6)
        ])

        result = self.analyze("--window", 2)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.summary()["brute_force_detections"], 0
        )

    def test_13_custom_correlation_window(self):
        events = [self.event(i) for i in range(1, 6)]
        events.append(self.event(20, "success"))

        self.write_events(events)

        result = self.analyze("--correlation-window", 10)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.summary()["success_correlations"], 0
        )

    def test_14_invalid_threshold(self):
        for value in ("0", "-1", "abc", "1.5"):
            with self.subTest(value=value):
                result = self.analyze("--threshold", value)
                self.assertEqual(result.returncode, 2)

    def test_15_invalid_detection_window(self):
        for value in ("0", "-1", "abc"):
            with self.subTest(value=value):
                result = self.analyze("--window", value)
                self.assertEqual(result.returncode, 2)

    def test_16_invalid_correlation_window(self):
        for value in ("0", "-5", "abc"):
            with self.subTest(value=value):
                result = self.analyze(
                    "--correlation-window", value
                )
                self.assertEqual(result.returncode, 2)

    def test_17_mixed_valid_invalid_events(self):
        invalid = self.event(2)
        invalid["src_ip"] = "invalid-ip"

        self.write_events([self.event(1), invalid])

        result = self.analyze()

        self.assertEqual(result.returncode, 2)
        self.assertIn("WARNINGS", result.stdout)
        self.assertEqual(self.summary()["rejected_events"], 1)
        self.assertEqual(self.summary()["unique_events"], 1)

    def test_18_all_invalid_events(self):
        invalid = self.event(1)
        invalid["src_ip"] = "invalid-ip"

        self.write_events([invalid])

        result = self.analyze()

        self.assertEqual(result.returncode, 1)
        self.assertIn("No valid", result.stderr)

    def test_19_conflicting_records(self):
        first = self.event(1)
        conflict = self.event(1, "success")

        self.write_events([first, conflict, self.event(2)])

        result = self.analyze()

        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.summary()["conflicting_groups"], 1)
        self.assertEqual(self.summary()["unique_events"], 1)

    def test_20_all_records_conflicting(self):
        self.write_events([
            self.event(1),
            self.event(1, "success"),
        ])

        result = self.analyze()

        self.assertEqual(result.returncode, 1)
        self.assertIn("No usable unique events", result.stderr)

    def test_21_same_input_output_protection(self):
        self.write_events([self.event(1)])

        original = self.file.read_bytes()

        result = self.run_cli(
            "--input", self.input_dir,
            "--output", self.input_dir,
        )

        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.file.read_bytes(), original)
        self.assertIn("must be different", result.stderr)

    def test_22_duplicate_handling(self):
        event = self.event(1)

        self.write_events([event, event.copy()])

        result = self.analyze()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.summary()["duplicate_events"], 1)
        self.assertEqual(self.summary()["unique_events"], 1)

    def test_23_report_creation(self):
        self.write_events([self.event(1)])

        result = self.analyze()

        self.assertEqual(result.returncode, 0, result.stderr)

        expected = {
            "analysis_summary.json",
            "detection_report.json",
            "brute_force_detections.csv",
            "success_correlations.csv",
        }

        actual = {p.name for p in self.output.iterdir()}

        self.assertEqual(actual, expected)

    def test_24_successful_correlation(self):
        events = [self.event(i) for i in range(1, 6)]
        events.append(self.event(15, "success"))

        self.write_events(events)

        result = self.analyze()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.summary()["success_correlations"], 1
        )

        report = json.loads(
            (self.output / "detection_report.json").read_text()
        )

        self.assertEqual(
            report["success_correlations"][0]["gap_seconds"],
            10,
        )

    def test_25_unknown_argument(self):
        result = self.analyze("--unknown-option")

        self.assertEqual(result.returncode, 2)
        self.assertIn("unrecognized arguments", result.stderr)


if __name__ == "__main__":
    unittest.main()
