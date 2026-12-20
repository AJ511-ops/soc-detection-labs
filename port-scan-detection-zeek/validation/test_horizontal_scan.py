"""Regression tests for horizontal port scan detection."""

import unittest
from pathlib import Path

from detections.vertical_scan import read_connections
from detections.horizontal_scan import detect_horizontal_scan


class TestHorizontalScan(unittest.TestCase):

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

    def boundary(self, seconds):
        events = self.scenario(2)
        events[-1]["ts"] = events[0]["ts"] + seconds

        return detect_horizontal_scan(events)

    def test_01_horizontal_scan(self):
        results = detect_horizontal_scan(self.scenario(2))

        self.assertEqual(len(results), 1)

        result = results[0]

        self.assertEqual(result["src_ip"], "192.0.2.12")
        self.assertEqual(result["dest_port"], 443)
        self.assertEqual(result["unique_hosts"], 10)
        self.assertEqual(result["duration_seconds"], 45)
        self.assertEqual(
            result["destination_hosts"],
            [f"198.51.100.{i}" for i in range(20, 30)]
        )

    def test_02_vertical_scan_excluded(self):
        self.assertEqual(
            detect_horizontal_scan(self.scenario(1)), []
        )

    def test_03_below_threshold(self):
        self.assertEqual(
            detect_horizontal_scan(self.scenario(4)), []
        )

    def test_04_repeated_host(self):
        self.assertEqual(
            detect_horizontal_scan(self.scenario(5)), []
        )

    def test_05_source_isolation(self):
        events = self.scenario(2)

        for event in events[:5]:
            event["id.orig_h"] = "192.0.2.50"

        self.assertEqual(detect_horizontal_scan(events), [])

    def test_06_destination_port_isolation(self):
        events = self.scenario(2)

        for event in events[:5]:
            event["id.resp_p"] = 8443

        self.assertEqual(detect_horizontal_scan(events), [])

    def test_07_boundary_59_seconds(self):
        results = self.boundary(59)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["duration_seconds"], 59)

    def test_08_boundary_60_seconds(self):
        self.assertEqual(self.boundary(60), [])

    def test_09_boundary_61_seconds(self):
        self.assertEqual(self.boundary(61), [])

    def test_10_udp_excluded(self):
        events = self.scenario(2)

        for event in events:
            event["proto"] = "udp"

        self.assertEqual(detect_horizontal_scan(events), [])

    def test_11_successful_connections_excluded(self):
        events = self.scenario(2)

        for event in events:
            event["conn_state"] = "SF"

        self.assertEqual(detect_horizontal_scan(events), [])

    def test_12_unsorted_input(self):
        events = self.scenario(2)
        events.reverse()

        results = detect_horizontal_scan(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["duration_seconds"], 45)

    def test_13_custom_threshold(self):
        events = self.scenario(4)

        results = detect_horizontal_scan(events, threshold=9)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["unique_hosts"], 9)

    def test_14_invalid_threshold(self):
        with self.assertRaises(ValueError):
            detect_horizontal_scan(self.events, threshold=0)

    def test_15_invalid_window(self):
        with self.assertRaises(ValueError):
            detect_horizontal_scan(self.events, window_seconds=0)


if __name__ == "__main__":
    unittest.main()
