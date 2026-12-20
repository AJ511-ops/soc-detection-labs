"""Validate both detection rules against synthetic Zeek scenarios."""

from pathlib import Path
import hashlib
import json

from detections.vertical_scan import (
    read_connections,
    detect_vertical_scan,
)

from detections.horizontal_scan import detect_horizontal_scan


ROOT = Path(__file__).resolve().parent.parent
DATASET = ROOT / "datasets" / "synthetic_conn.tsv"
OUTPUT = ROOT / "reports" / "combined_validation.json"

EXPECTED_HASH = (
    "2e4346061e23827b5faa9e9d4aad517a"
    "0f87dda8895ac5afc85af7dd99cc10e1"
)


def main():
    checksum = hashlib.sha256(DATASET.read_bytes()).hexdigest()

    if checksum != EXPECTED_HASH:
        raise ValueError("Original dataset checksum mismatch")

    events = read_connections(DATASET)

    if len(events) != 79:
        raise ValueError("Unexpected unique connection count")

    vertical = detect_vertical_scan(events)
    horizontal = detect_horizontal_scan(events)

    print("\n===== COMBINED DETECTION VALIDATION =====\n")

    print(
        f"{'Test':<8}"
        f"{'Vertical':<14}"
        f"{'Horizontal':<14}"
        f"{'Result'}"
    )

    print("-" * 45)

    scenarios = []
    passed = 0

    for number in range(1, 9):
        prefix = f"CSynthetic{number:02d}"

        subset = [
            event for event in events
            if event["uid"].startswith(prefix)
        ]

        if not subset:
            raise ValueError(f"Missing scenario T{number:02d}")

        v_count = len(detect_vertical_scan(subset))
        h_count = len(detect_horizontal_scan(subset))

        expected_v = 1 if number == 1 else 0
        expected_h = 1 if number == 2 else 0

        success = (
            v_count == expected_v
            and h_count == expected_h
        )

        status = "PASS" if success else "FAIL"

        if success:
            passed += 1

        scenarios.append({
            "scenario": f"T{number:02d}",
            "expected_vertical": expected_v,
            "observed_vertical": v_count,
            "expected_horizontal": expected_h,
            "observed_horizontal": h_count,
            "status": status,
        })

        print(
            f"T{number:02d}     "
            f"{v_count:<14}"
            f"{h_count:<14}"
            f"{status}"
        )

    if passed != 8:
        raise ValueError("Scenario validation failed")

    if len(vertical) != 1 or len(horizontal) != 1:
        raise ValueError("Unexpected combined detection count")

    if vertical[0]["src_ip"] != "192.0.2.11":
        raise ValueError("Incorrect vertical scan source")

    if horizontal[0]["src_ip"] != "192.0.2.12":
        raise ValueError("Incorrect horizontal scan source")

    report = {
        "dataset": DATASET.name,
        "sha256": checksum,
        "unique_connections": len(events),
        "scenarios_tested": len(scenarios),
        "scenarios_passed": passed,
        "scenarios_failed": len(scenarios) - passed,
        "vertical_detections": vertical,
        "horizontal_detections": horizontal,
        "scenario_results": scenarios,
        "validation_status": "PASS",
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    OUTPUT.write_text(
        json.dumps(report, indent=4, allow_nan=False) + "\n",
        encoding="utf-8"
    )

    saved = json.loads(OUTPUT.read_text(encoding="utf-8"))

    if saved != report:
        raise ValueError("Report verification failed")

    print("\n===== VALIDATION SUMMARY =====")
    print("Dataset integrity: PASS")
    print("Unique connections:", len(events))
    print("Scenarios tested:", len(scenarios))
    print("Scenarios passed:", passed)
    print("Scenarios failed:", len(scenarios) - passed)
    print("Vertical detections:", len(vertical))
    print("Horizontal detections:", len(horizontal))
    print("Total detections:", len(vertical) + len(horizontal))
    print("Report integrity: PASS")
    print("Report saved: reports/combined_validation.json")
    print("\nALL COMBINED VALIDATION CHECKS PASSED")


if __name__ == "__main__":
    main()
