"""Regression tests for vertical port scan detection."""

import unittest
from pathlib import Path

from detections.vertical_scan import (
    read_connections,
    detect_vertical_scan,
)


class TestVerticalScan(unittest.TestCase):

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
            event for event in self.events
            if event["uid"].startswith(prefix)
        ]

        self.assertTrue(events)
        return events

    def boundary(self, seconds):
        events = [
            event.copy()
            for event in self.scenario(1)
        ]

        events[-1]["ts"] = events[0]["ts"] + seconds

        return detect_vertical_scan(events)

    def test_01_vertical_scan(self):
        results = detect_vertical_scan(self.scenario(1))

        self.assertEqual(len(results), 1)

        result = results[0]

        self.assertEqual(result["src_ip"], "192.0.2.11")
        self.assertEqual(result["dest_ip"], "198.51.100.10")
        self.assertEqual(result["unique_ports"], 10)
        self.assertEqual(result["duration_seconds"], 45)
        self.assertEqual(
            result["destination_ports"],
            list(range(8000, 8010))
        )

    def test_02_horizontal_scan_excluded(self):
        self.assertEqual(
            detect_vertical_scan(self.scenario(2)), []
        )

    def test_03_below_threshold(self):
        self.assertEqual(
            detect_vertical_scan(self.scenario(3)), []
        )

    def test_04_multiple_hosts_excluded(self):
        self.assertEqual(
            detect_vertical_scan(self.scenario(4)), []
        )

    def test_05_repeated_port(self):
        self.assertEqual(
            detect_vertical_scan(self.scenario(5)), []
        )

    def test_06_expired_window(self):
        self.assertEqual(
            detect_vertical_scan(self.scenario(6)), []
        )

    def test_07_source_isolation(self):
        self.assertEqual(
            detect_vertical_scan(self.scenario(7)), []
        )

    def test_08_duplicate_handling(self):
        events = self.scenario(8)

        self.assertEqual(len(events), 9)
        self.assertEqual(detect_vertical_scan(events), [])

    def test_09_boundary_59_seconds(self):
        results = self.boundary(59)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["duration_seconds"], 59)

    def test_10_boundary_60_seconds(self):
        self.assertEqual(self.boundary(60), [])

    def test_11_boundary_61_seconds(self):
        self.assertEqual(self.boundary(61), [])


if __name__ == "__main__":
    unittest.main()
