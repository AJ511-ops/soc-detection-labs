"""End-to-end regression tests using synthetic SSH authentication datasets."""

import csv
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest

from pathlib import Path


class TestEndToEnd(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.project = Path(__file__).resolve().parents[1]

        cls.datasets = (
            cls.project.parent
            / "ssh-brute-force-detection-splunk"
            / "datasets"
        )

        cls.original = cls.datasets / "ssh_p01_batch01.csv"

        cls.alert = (
            cls.datasets
            / "ssh_alert_p01-311e9fdbb9ae.csv"
        )

        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp_dir.cleanup)

        cls.output = Path(cls.temp_dir.name)

        cls.before = {
            file.name: hashlib.sha256(
                file.read_bytes()
            ).hexdigest()
            for file in (cls.original, cls.alert)
        }

        cls.results = {}

        for name, source in [
            ("original", cls.original),
            ("alert", cls.alert),
            ("combined", cls.datasets),
        ]:

            destination = cls.output / name

            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(cls.project / "main.py"),
                    "--input",
                    str(source),
                    "--output",
                    str(destination),
                ],
                capture_output=True,
                text=True,
                timeout=30,
                cwd=cls.project,
            )

            if result.returncode != 0:
                raise RuntimeError(
                    f"Analysis failed for {name}: "
                    f"{result.stdout} {result.stderr}"
                )

            cls.results[name] = json.loads(
                (destination / "detection_report.json")
                .read_text(encoding="utf-8")
            )

    def test_01_original_dataset_checksum(self):
        expected = (
            "b96c2cb44cdfcf427ebdba72ab09066c"
            "84b40ee9d07f7d0fc324a2b31d4fb1d6"
        )

        self.assertEqual(
            self.before[self.original.name],
            expected,
        )

    def test_02_original_dataset_statistics(self):
        summary = self.results["original"]["summary"]

        self.assertEqual(summary["raw_events"], 7)
        self.assertEqual(summary["unique_events"], 6)
        self.assertEqual(summary["duplicate_events"], 1)
        self.assertEqual(summary["unique_failures"], 5)
        self.assertEqual(summary["unique_successes"], 1)

    def test_03_original_brute_force_detection(self):
        detections = self.results["original"][
            "brute_force_detections"
        ]

        self.assertEqual(len(detections), 1)

        detection = detections[0]

        self.assertEqual(detection["src_ip"], "192.0.2.10")
        self.assertEqual(detection["dest_host"], "lab-a")
        self.assertEqual(detection["user"], "demo-user")
        self.assertEqual(detection["failed_attempts"], 5)
        self.assertEqual(detection["duration_seconds"], 240)
        self.assertEqual(detection["run_id"], "p01-r01")

    def test_04_original_detection_timestamps(self):
        detection = self.results["original"][
            "brute_force_detections"
        ][0]

        self.assertEqual(
            detection["first_failure"],
            "2026-12-16T10:00:10Z",
        )

        self.assertEqual(
            detection["last_failure"],
            "2026-12-16T10:04:10Z",
        )

    def test_05_original_success_correlation(self):
        correlations = self.results["original"][
            "success_correlations"
        ]

        self.assertEqual(len(correlations), 1)

        result = correlations[0]

        self.assertEqual(result["gap_seconds"], 10)
        self.assertEqual(result["failed_attempts"], 5)
        self.assertEqual(result["src_ip"], "192.0.2.10")

        self.assertEqual(
            result["success_time"],
            "2026-12-16T10:04:20Z",
        )

        self.assertEqual(
            result["investigation_status"],
            "REVIEW REQUIRED",
        )

    def test_06_alert_dataset_statistics(self):
        summary = self.results["alert"]["summary"]

        self.assertEqual(summary["raw_events"], 7)
        self.assertEqual(summary["unique_events"], 6)
        self.assertEqual(summary["duplicate_events"], 1)
        self.assertEqual(summary["unique_failures"], 6)
        self.assertEqual(summary["unique_successes"], 0)

    def test_07_alert_first_detection(self):
        detections = self.results["alert"][
            "brute_force_detections"
        ]

        self.assertEqual(len(detections), 2)

        first = detections[0]

        self.assertEqual(first["src_ip"], "192.0.2.20")
        self.assertEqual(first["failed_attempts"], 5)
        self.assertEqual(first["duration_seconds"], 190)
        self.assertEqual(first["event_id"], "ssh-005")

        self.assertEqual(
            first["last_failure"],
            "2026-12-17T13:59:20Z",
        )

    def test_08_alert_subsequent_detection(self):
        second = self.results["alert"][
            "brute_force_detections"
        ][1]

        self.assertEqual(second["failed_attempts"], 6)
        self.assertEqual(second["duration_seconds"], 240)
        self.assertEqual(second["event_id"], "ssh-006")

        self.assertEqual(
            second["last_failure"],
            "2026-12-17T14:00:10Z",
        )

    def test_09_alert_no_success_correlation(self):
        self.assertEqual(
            self.results["alert"]["success_correlations"],
            [],
        )

    def test_10_combined_dataset_statistics(self):
        summary = self.results["combined"]["summary"]

        expected = {
            "datasets_processed": 2,
            "raw_events": 14,
            "valid_events": 14,
            "unique_events": 12,
            "duplicate_events": 2,
            "rejected_events": 0,
            "conflicting_groups": 0,
            "unique_failures": 11,
            "unique_successes": 1,
            "brute_force_detections": 3,
            "success_correlations": 1,
        }

        for field, value in expected.items():
            with self.subTest(field=field):
                self.assertEqual(summary[field], value)

    def test_11_combined_run_isolation(self):
        combined = self.results["combined"]

        expected_detections = (
            self.results["original"]["brute_force_detections"]
            + self.results["alert"]["brute_force_detections"]
        )

        expected_correlations = (
            self.results["original"]["success_correlations"]
            + self.results["alert"]["success_correlations"]
        )

        self.assertEqual(
            combined["brute_force_detections"],
            expected_detections,
        )

        self.assertEqual(
            combined["success_correlations"],
            expected_correlations,
        )

    def test_12_csv_json_consistency(self):
        folder = self.output / "combined"

        for filename, key in [
            (
                "brute_force_detections.csv",
                "brute_force_detections",
            ),
            (
                "success_correlations.csv",
                "success_correlations",
            ),
        ]:
            with self.subTest(filename=filename):
                with (folder / filename).open(
                    encoding="utf-8", newline=""
                ) as file:
                    rows = list(csv.DictReader(file))

                records = self.results["combined"][key]

                self.assertEqual(len(rows), len(records))

                for row, record in zip(rows, records):
                    expected = {
                        field: str(value)
                        for field, value in record.items()
                    }

                    self.assertEqual(row, expected)

    def test_13_original_files_unchanged(self):
        after = {
            file.name: hashlib.sha256(
                file.read_bytes()
            ).hexdigest()
            for file in (self.original, self.alert)
        }

        self.assertEqual(self.before, after)


if __name__ == "__main__":
    unittest.main()
