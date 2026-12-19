"""Regression tests for successful SSH login correlation."""

import unittest

from datetime import datetime, timedelta, timezone

from src.correlation import correlate_success_after_failures
from src.detector import deduplicate_events


class TestCorrelation(unittest.TestCase):

    def setUp(self):
        self.base = datetime(
            2026, 12, 16, 10, 0, 0,
            tzinfo=timezone.utc,
        )

    def event(self, number, seconds, result="failure", **changes):
        event = {
            "event_time": self.base + timedelta(seconds=seconds),
            "dataset_id": "ssh-synthetic-v1",
            "run_id": "test-run-01",
            "event_id": f"ssh-{number:03d}",
            "src_ip": "192.0.2.10",
            "dest_host": "lab-a",
            "user": "demo-user",
            "result": result,
            "message": "Synthetic SSH event",
        }

        event.update(changes)
        return event

    def failures(self):
        return [
            self.event(number, seconds)
            for number, seconds in enumerate(
                [0, 60, 120, 180, 240], 1
            )
        ]

    def scenario(self, gap=10, **changes):
        events = self.failures()

        events.append(
            self.event(6, 240 + gap, "success", **changes)
        )

        return events

    def test_01_empty_input(self):
        self.assertEqual(
            correlate_success_after_failures([]), []
        )

    def test_02_failures_without_success(self):
        results = correlate_success_after_failures(self.failures())
        self.assertEqual(results, [])

    def test_03_success_without_failures(self):
        events = [self.event(1, 10, "success")]

        self.assertEqual(
            correlate_success_after_failures(events), []
        )

    def test_04_success_after_five_failures(self):
        results = correlate_success_after_failures(self.scenario())

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["failed_attempts"], 5)
        self.assertEqual(results[0]["gap_seconds"], 10)

    def test_05_below_failure_threshold(self):
        events = self.failures()[:4]
        events.append(self.event(6, 250, "success"))

        self.assertEqual(
            correlate_success_after_failures(events), []
        )

    def test_06_different_source_ip(self):
        events = self.scenario(src_ip="192.0.2.20")

        self.assertEqual(
            correlate_success_after_failures(events), []
        )

    def test_07_different_destination(self):
        events = self.scenario(dest_host="lab-b")

        self.assertEqual(
            correlate_success_after_failures(events), []
        )

    def test_08_different_username(self):
        events = self.scenario(user="another-user")

        self.assertEqual(
            correlate_success_after_failures(events), []
        )

    def test_09_different_run(self):
        events = self.scenario(run_id="test-run-02")

        self.assertEqual(
            correlate_success_after_failures(events), []
        )

    def test_10_different_dataset(self):
        events = self.scenario(dataset_id="ssh-synthetic-v2")

        self.assertEqual(
            correlate_success_after_failures(events), []
        )

    def test_11_zero_second_gap(self):
        results = correlate_success_after_failures(
            self.scenario(gap=0)
        )

        self.assertEqual(results, [])

    def test_12_one_second_gap(self):
        results = correlate_success_after_failures(
            self.scenario(gap=1)
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["gap_seconds"], 1)

    def test_13_exact_300_second_gap(self):
        results = correlate_success_after_failures(
            self.scenario(gap=300)
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["gap_seconds"], 300)

    def test_14_outside_300_second_gap(self):
        results = correlate_success_after_failures(
            self.scenario(gap=301)
        )

        self.assertEqual(results, [])

    def test_15_success_before_threshold(self):
        events = self.failures()
        events.append(self.event(6, 200, "success"))

        self.assertEqual(
            correlate_success_after_failures(events), []
        )

    def test_16_unsorted_input(self):
        events = self.scenario()[::-1]

        results = correlate_success_after_failures(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["gap_seconds"], 10)

    def test_17_multiple_independent_bursts(self):
        events = self.scenario()

        events.extend([
            self.event(7, 900),
            self.event(8, 960),
            self.event(9, 1020),
            self.event(10, 1080),
            self.event(11, 1140),
            self.event(12, 1160, "success"),
        ])

        results = correlate_success_after_failures(events)

        self.assertEqual(len(results), 2)
        self.assertEqual(
            [r["gap_seconds"] for r in results],
            [10, 20],
        )

    def test_18_latest_qualifying_failure(self):
        events = self.failures()
        events.append(self.event(6, 250))
        events.append(self.event(7, 260, "success"))

        results = correlate_success_after_failures(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["failed_attempts"], 6)
        self.assertEqual(results[0]["gap_seconds"], 10)
        self.assertEqual(
            results[0]["failure_event_id"], "ssh-006"
        )

    def test_19_duplicate_failure_prevention(self):
        events = self.failures()[:4]
        events.append(events[-1].copy())
        events.append(self.event(6, 250, "success"))

        unique, duplicates, conflicts = deduplicate_events(events)

        self.assertEqual(len(duplicates), 1)
        self.assertFalse(conflicts)

        self.assertEqual(
            correlate_success_after_failures(unique), []
        )

    def test_20_duplicate_success_prevention(self):
        events = self.scenario()
        events.append(events[-1].copy())

        unique, duplicates, conflicts = deduplicate_events(events)

        self.assertEqual(len(duplicates), 1)
        self.assertFalse(conflicts)

        results = correlate_success_after_failures(unique)

        self.assertEqual(len(results), 1)

    def test_21_custom_threshold(self):
        events = self.failures()[:3]
        events.append(self.event(6, 130, "success"))

        results = correlate_success_after_failures(
            events,
            threshold=3,
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["failed_attempts"], 3)

    def test_22_custom_correlation_window(self):
        results = correlate_success_after_failures(
            self.scenario(gap=61),
            correlation_seconds=60,
        )

        self.assertEqual(results, [])

    def test_23_invalid_correlation_window(self):
        for value in (0, -1, 1.5, True, "300", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    correlate_success_after_failures(
                        [],
                        correlation_seconds=value,
                    )

    def test_24_failure_window_expired(self):
        events = self.scenario()

        results = correlate_success_after_failures(
            events,
            window_seconds=120,
        )

        self.assertEqual(results, [])

    def test_25_correlation_metadata(self):
        result = correlate_success_after_failures(
            self.scenario()
        )[0]

        self.assertEqual(result["src_ip"], "192.0.2.10")
        self.assertEqual(result["dest_host"], "lab-a")
        self.assertEqual(result["user"], "demo-user")
        self.assertEqual(result["run_id"], "test-run-01")
        self.assertEqual(result["failure_event_id"], "ssh-005")
        self.assertEqual(result["success_event_id"], "ssh-006")
        self.assertEqual(result["first_failure"], self.base)
        self.assertEqual(
            result["last_failure"],
            self.base + timedelta(seconds=240),
        )
        self.assertEqual(
            result["success_time"],
            self.base + timedelta(seconds=250),
        )
        self.assertEqual(
            result["investigation_status"],
            "REVIEW REQUIRED",
        )


if __name__ == "__main__":
    unittest.main()
