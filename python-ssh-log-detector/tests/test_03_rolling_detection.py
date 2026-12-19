"""Regression tests for rolling SSH brute-force detection."""

import unittest

from datetime import datetime, timedelta, timezone

from src.detector import deduplicate_events
from src.rolling_detector import detect_brute_force


class TestRollingDetection(unittest.TestCase):

    def setUp(self):
        self.base = datetime(
            2026, 12, 16, 10, 0, 0,
            tzinfo=timezone.utc,
        )

    def event(self, number, seconds, **changes):
        event = {
            "event_time": self.base + timedelta(seconds=seconds),
            "dataset_id": "ssh-synthetic-v1",
            "run_id": "test-run-01",
            "event_id": f"ssh-{number:03d}",
            "src_ip": "192.0.2.10",
            "dest_host": "lab-a",
            "user": "demo-user",
            "result": "failure",
            "message": "Synthetic SSH event",
        }

        event.update(changes)
        return event

    def failures(self, seconds):
        return [
            self.event(number, second)
            for number, second in enumerate(seconds, 1)
        ]

    def test_01_empty_input(self):
        self.assertEqual(detect_brute_force([]), [])

    def test_02_single_failure(self):
        events = self.failures([0])
        self.assertEqual(detect_brute_force(events), [])

    def test_03_below_threshold(self):
        events = self.failures([0, 60, 120, 180])
        self.assertEqual(detect_brute_force(events), [])

    def test_04_exact_threshold(self):
        events = self.failures([0, 60, 120, 180, 240])

        results = detect_brute_force(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["failed_attempts"], 5)
        self.assertEqual(results[0]["duration_seconds"], 240)

    def test_05_six_failures(self):
        events = self.failures([0, 30, 60, 90, 120, 150])

        results = detect_brute_force(events)

        self.assertEqual(len(results), 2)
        self.assertEqual(
            [r["failed_attempts"] for r in results],
            [5, 6],
        )

    def test_06_exact_300_second_boundary(self):
        events = self.failures([0, 60, 120, 180, 300])

        results = detect_brute_force(events)

        self.assertEqual(results, [])

    def test_26_inside_299_second_boundary(self):
        events = self.failures([0, 60, 120, 180, 299])

        results = detect_brute_force(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["duration_seconds"], 299)

    def test_07_outside_300_second_boundary(self):
        events = self.failures([0, 60, 120, 180, 301])

        self.assertEqual(detect_brute_force(events), [])

    def test_08_fixed_bucket_boundary_crossing(self):
        events = self.failures([180, 240, 270, 310, 360])

        results = detect_brute_force(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["failed_attempts"], 5)
        self.assertEqual(results[0]["duration_seconds"], 180)

    def test_09_different_source_ip(self):
        events = self.failures([0, 60, 120, 180, 240])
        events[-1]["src_ip"] = "192.0.2.20"

        self.assertEqual(detect_brute_force(events), [])

    def test_10_different_destination_host(self):
        events = self.failures([0, 60, 120, 180, 240])
        events[-1]["dest_host"] = "lab-b"

        self.assertEqual(detect_brute_force(events), [])

    def test_11_different_username(self):
        events = self.failures([0, 60, 120, 180, 240])
        events[-1]["user"] = "another-user"

        self.assertEqual(detect_brute_force(events), [])

    def test_12_different_run_id(self):
        events = self.failures([0, 60, 120, 180, 240])
        events[-1]["run_id"] = "test-run-02"

        self.assertEqual(detect_brute_force(events), [])

    def test_13_different_dataset_id(self):
        events = self.failures([0, 60, 120, 180, 240])
        events[-1]["dataset_id"] = "ssh-synthetic-v2"

        self.assertEqual(detect_brute_force(events), [])

    def test_14_success_excluded_from_count(self):
        events = self.failures([0, 60, 120, 180, 240])
        events[2]["result"] = "success"

        self.assertEqual(detect_brute_force(events), [])

    def test_15_unsorted_input(self):
        events = self.failures([0, 60, 120, 180, 240])

        results = detect_brute_force(events[::-1])

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["first_failure"], self.base)
        self.assertEqual(results[0]["duration_seconds"], 240)

    def test_16_identical_timestamps(self):
        events = self.failures([0, 0, 0, 0, 0])

        results = detect_brute_force(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["duration_seconds"], 0)

    def test_17_duplicate_prevention(self):
        events = self.failures([0, 60, 120, 180])
        events.append(events[-1].copy())

        unique, duplicates, conflicts = deduplicate_events(events)

        self.assertEqual(len(duplicates), 1)
        self.assertFalse(conflicts)
        self.assertEqual(detect_brute_force(unique), [])

    def test_18_expired_event_removal(self):
        events = self.failures([0, 100, 150, 200, 301, 350])

        results = detect_brute_force(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["failed_attempts"], 5)
        self.assertEqual(results[0]["duration_seconds"], 250)

    def test_19_custom_threshold(self):
        events = self.failures([0, 30, 60])

        results = detect_brute_force(events, threshold=3)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["failed_attempts"], 3)

    def test_20_custom_window(self):
        events = self.failures([0, 60, 120, 180, 240])

        results = detect_brute_force(
            events,
            window_seconds=120,
        )

        self.assertEqual(results, [])

    def test_21_invalid_threshold(self):
        for value in (0, -1, 1.5, True, "5", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    detect_brute_force([], threshold=value)

    def test_22_invalid_window(self):
        for value in (0, -10, 1.5, True, "300", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    detect_brute_force([], window_seconds=value)

    def test_23_independent_bursts(self):
        events = self.failures([
            0, 30, 60, 90, 120,
            900, 930, 960, 990, 1020,
        ])

        results = detect_brute_force(events)

        self.assertEqual(len(results), 2)
        self.assertEqual(
            [r["failed_attempts"] for r in results],
            [5, 5],
        )

    def test_24_parallel_sources(self):
        first = self.failures([0, 30, 60, 90, 120])

        second = [
            self.event(
                number,
                second,
                src_ip="192.0.2.20",
            )
            for number, second in enumerate(
                [10, 40, 70, 100, 130], 1
            )
        ]

        results = detect_brute_force(first + second)

        self.assertEqual(len(results), 2)
        self.assertEqual(
            {r["src_ip"] for r in results},
            {"192.0.2.10", "192.0.2.20"},
        )

    def test_25_detection_metadata(self):
        events = self.failures([0, 60, 120, 180, 240])

        result = detect_brute_force(events)[0]

        self.assertEqual(result["severity"], "HIGH")
        self.assertEqual(result["event_id"], "ssh-005")
        self.assertEqual(result["user"], "demo-user")
        self.assertEqual(result["dest_host"], "lab-a")
        self.assertEqual(result["src_ip"], "192.0.2.10")
        self.assertEqual(result["run_id"], "test-run-01")
        self.assertEqual(
            result["alert_name"],
            "SSH Brute Force Detection",
        )


if __name__ == "__main__":
    unittest.main()
