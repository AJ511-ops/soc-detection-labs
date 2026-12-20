"""Evaluate detection behavior under simulated benign conditions."""

import unittest
from pathlib import Path

from detections.vertical_scan import (
    read_connections,
    detect_vertical_scan,
)

from detections.horizontal_scan import detect_horizontal_scan


class TestFalsePositives(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        dataset = (
            Path(__file__).resolve().parent.parent
            / "datasets"
            / "synthetic_conn.tsv"
        )

        cls.events = read_connections(dataset)

    def scenario(self, number):
        prefix = f"CSynthetic{number:02d}"

        events = [
            event.copy()
            for event in self.events
            if event["uid"].startswith(prefix)
        ]

        self.assertTrue(events)
        return events

    def test_01_authorized_inventory_can_trigger(self):
        events = self.scenario(1)

        results = detect_vertical_scan(events)

        self.assertEqual(len(results), 1)

    def test_02_failed_health_checks_can_trigger(self):
        events = self.scenario(2)

        results = detect_horizontal_scan(events)

        self.assertEqual(len(results), 1)

    def test_03_application_retries(self):
        events = self.scenario(5)

        self.assertEqual(detect_vertical_scan(events), [])
        self.assertEqual(detect_horizontal_scan(events), [])

    def test_04_successful_service_connections(self):
        events = self.scenario(1)

        for event in events:
            event["conn_state"] = "SF"

        self.assertEqual(detect_vertical_scan(events), [])

    def test_05_successful_health_checks(self):
        events = self.scenario(2)

        for event in events:
            event["conn_state"] = "SF"

        self.assertEqual(detect_horizontal_scan(events), [])

    def test_06_mixed_connection_states(self):
        events = self.scenario(1)

        for event in events[:5]:
            event["conn_state"] = "SF"

        self.assertEqual(detect_vertical_scan(events), [])

    def test_07_independent_monitoring_sources(self):
        events = self.scenario(2)

        for event in events[:5]:
            event["id.orig_h"] = "192.0.2.100"

        self.assertEqual(detect_horizontal_scan(events), [])

    def test_08_empty_dataset(self):
        self.assertEqual(detect_vertical_scan([]), [])
        self.assertEqual(detect_horizontal_scan([]), [])


if __name__ == "__main__":
    unittest.main()
