"""Regression tests for duplicate handling and event isolation."""

import unittest

from datetime import datetime, timedelta, timezone

from src.detector import (
    authentication_key,
    event_key,
    deduplicate_events,
)


class TestDeduplication(unittest.TestCase):

    def setUp(self):
        self.event = {
            "event_time": datetime(
                2026, 12, 16, 10, 0, 10,
                tzinfo=timezone.utc
            ),
            "dataset_id": "ssh-synthetic-v1",
            "run_id": "test-run-01",
            "event_id": "ssh-001",
            "src_ip": "192.0.2.10",
            "dest_host": "lab-a",
            "user": "demo-user",
            "result": "failure",
            "message": "Synthetic SSH event",
        }

    def modified_event(self, **changes):
        return {**self.event, **changes}

    def test_01_empty_input(self):
        unique, duplicates, conflicts = deduplicate_events([])

        self.assertEqual(unique, [])
        self.assertEqual(duplicates, [])
        self.assertEqual(conflicts, [])

    def test_02_single_event(self):
        unique, duplicates, conflicts = deduplicate_events(
            [self.event]
        )

        self.assertEqual(unique, [self.event])
        self.assertFalse(duplicates)
        self.assertFalse(conflicts)

    def test_03_exact_duplicate(self):
        events = [self.event, self.event.copy()]

        unique, duplicates, conflicts = deduplicate_events(events)

        self.assertEqual(len(unique), 1)
        self.assertEqual(len(duplicates), 1)
        self.assertFalse(conflicts)

    def test_04_multiple_duplicates(self):
        events = [self.event.copy() for _ in range(10)]

        unique, duplicates, conflicts = deduplicate_events(events)

        self.assertEqual(len(unique), 1)
        self.assertEqual(len(duplicates), 9)
        self.assertFalse(conflicts)

    def test_05_different_event_ids(self):
        second = self.modified_event(event_id="ssh-002")

        unique, duplicates, conflicts = deduplicate_events(
            [self.event, second]
        )

        self.assertEqual(len(unique), 2)
        self.assertFalse(duplicates)
        self.assertFalse(conflicts)

    def test_06_run_isolation(self):
        second = self.modified_event(run_id="test-run-02")

        unique, duplicates, conflicts = deduplicate_events(
            [self.event, second]
        )

        self.assertEqual(len(unique), 2)
        self.assertFalse(duplicates)
        self.assertFalse(conflicts)

    def test_07_dataset_isolation(self):
        second = self.modified_event(dataset_id="ssh-synthetic-v2")

        unique, duplicates, conflicts = deduplicate_events(
            [self.event, second]
        )

        self.assertEqual(len(unique), 2)
        self.assertFalse(duplicates)
        self.assertFalse(conflicts)

    def test_08_source_ip_isolation(self):
        second = self.modified_event(src_ip="192.0.2.20")

        unique, duplicates, conflicts = deduplicate_events(
            [self.event, second]
        )

        self.assertEqual(len(unique), 2)
        self.assertFalse(duplicates)
        self.assertFalse(conflicts)

    def test_09_destination_host_isolation(self):
        second = self.modified_event(dest_host="lab-b")

        unique, duplicates, conflicts = deduplicate_events(
            [self.event, second]
        )

        self.assertEqual(len(unique), 2)
        self.assertFalse(duplicates)
        self.assertFalse(conflicts)

    def test_10_username_isolation(self):
        second = self.modified_event(user="another-user")

        unique, duplicates, conflicts = deduplicate_events(
            [self.event, second]
        )

        self.assertEqual(len(unique), 2)
        self.assertFalse(duplicates)
        self.assertFalse(conflicts)

    def test_11_conflicting_result(self):
        second = self.modified_event(result="success")

        unique, duplicates, conflicts = deduplicate_events(
            [self.event, second]
        )

        self.assertFalse(unique)
        self.assertFalse(duplicates)
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(len(conflicts[0]["records"]), 2)

    def test_12_conflicting_timestamp(self):
        second = self.modified_event(
            event_time=self.event["event_time"]
            + timedelta(seconds=30)
        )

        unique, duplicates, conflicts = deduplicate_events(
            [self.event, second]
        )

        self.assertFalse(unique)
        self.assertFalse(duplicates)
        self.assertEqual(len(conflicts), 1)

    def test_13_conflicting_message(self):
        second = self.modified_event(message="Different message")

        unique, duplicates, conflicts = deduplicate_events(
            [self.event, second]
        )

        self.assertFalse(unique)
        self.assertFalse(duplicates)
        self.assertEqual(len(conflicts), 1)

    def test_14_mixed_records(self):
        second = self.modified_event(event_id="ssh-002")
        third = self.modified_event(event_id="ssh-003")
        conflict = self.modified_event(
            event_id="ssh-003",
            result="success",
        )

        events = [
            self.event,
            self.event.copy(),
            second,
            third,
            conflict,
        ]

        unique, duplicates, conflicts = deduplicate_events(events)

        self.assertEqual(len(unique), 2)
        self.assertEqual(len(duplicates), 1)
        self.assertEqual(len(conflicts), 1)

        self.assertEqual(
            {event["event_id"] for event in unique},
            {"ssh-001", "ssh-002"},
        )

    def test_15_chronological_order(self):
        later = self.modified_event(
            event_id="ssh-002",
            event_time=self.event["event_time"]
            + timedelta(seconds=60),
        )

        unique, duplicates, conflicts = deduplicate_events(
            [later, self.event, self.event.copy()]
        )

        self.assertEqual(unique[0]["event_id"], "ssh-001")
        self.assertEqual(unique[1]["event_id"], "ssh-002")
        self.assertEqual(len(duplicates), 1)
        self.assertFalse(conflicts)

    def test_16_authentication_key(self):
        expected = (
            "ssh-synthetic-v1",
            "test-run-01",
            "192.0.2.10",
            "lab-a",
            "demo-user",
        )

        self.assertEqual(authentication_key(self.event), expected)

    def test_17_event_key(self):
        expected = authentication_key(self.event) + ("ssh-001",)

        self.assertEqual(event_key(self.event), expected)

    def test_18_conflict_quarantine(self):
        conflict = self.modified_event(result="success")

        events = [
            self.event,
            self.event.copy(),
            conflict,
        ]

        unique, duplicates, conflicts = deduplicate_events(events)

        self.assertFalse(unique)
        self.assertFalse(duplicates)
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(len(conflicts[0]["records"]), 3)


if __name__ == "__main__":
    unittest.main()
