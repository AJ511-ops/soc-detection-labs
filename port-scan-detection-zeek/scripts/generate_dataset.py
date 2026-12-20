"""Generate synthetic Zeek-compatible connection logs for detection testing."""

from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "datasets" / "synthetic_conn.tsv"

FIELDS = (
    "ts uid id.orig_h id.orig_p id.resp_h id.resp_p "
    "proto service duration orig_bytes resp_bytes conn_state "
    "local_orig local_resp missed_bytes history orig_pkts "
    "orig_ip_bytes resp_pkts resp_ip_bytes tunnel_parents ip_proto"
).split()

TYPES = (
    "time string addr port addr port enum string interval "
    "count count string bool bool count string count count "
    "count count set[string] count"
).split()

BASE = datetime(
    2026, 12, 20, 10, 0, 0,
    tzinfo=timezone.utc
).timestamp()


def generate_events():
    events = []

    def add(case, position, source, destination, port, offset):
        timestamp = BASE + (case - 1) * 120 + offset

        row = [
            f"{timestamp:.6f}",
            f"CSynthetic{case:02d}{position:04d}",
            f"192.0.2.{source}",
            str(40000 + case * 100 + position),
            f"198.51.100.{destination}",
            str(port),
            "tcp",
            "-",
            "-",
            "-",
            "-",
            "S0",
            "-",
            "-",
            "0",
            "S",
            "1",
            "60",
            "0",
            "0",
            "-",
            "6",
        ]

        if len(row) != len(FIELDS):
            raise ValueError("Unexpected field count")

        events.append(row)

    # T01: Vertical threshold reached.
    for i in range(10):
        add(1, i, 11, 10, 8000 + i, i * 5)

    # T02: Horizontal threshold reached.
    for i in range(10):
        add(2, i, 12, 20 + i, 443, i * 5)

    # T03: Vertical activity below threshold.
    for i in range(9):
        add(3, i, 13, 30, 8100 + i, i * 5)

    # T04: Horizontal activity below threshold.
    for i in range(9):
        add(4, i, 14, 40 + i, 443, i * 5)

    # T05: Repeated connections to one destination port.
    for i in range(12):
        add(5, i, 15, 50, 443, i * 4)

    # T06: Ten distinct ports spread across 63 seconds.
    for i in range(10):
        add(6, i, 16, 60, 8200 + i, i * 7)

    # T07: Two independent sources with five ports each.
    for i in range(10):
        add(7, i, 17 + i % 2, 70, 8300 + i, i * 5)

    # T08: Nine distinct ports plus an exact duplicate.
    for i in range(9):
        add(8, i, 19, 80, 8400 + i, i * 5)

    events.append(events[-1].copy())

    return events


def main():
    if len(FIELDS) != 22 or len(TYPES) != 22:
        raise ValueError("Schema mismatch")

    events = generate_events()

    headers = [
        r"#separator \x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tconn",
        "#open\t2026-12-20-10-00-00",
        "#fields\t" + "\t".join(FIELDS),
        "#types\t" + "\t".join(TYPES),
    ]

    lines = headers + ["\t".join(row) for row in events]
    lines.append("#close\t2026-12-20-10-15-00")

    content = "\n".join(lines) + "\n"

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    if OUTPUT.exists() and OUTPUT.read_text(encoding="utf-8") != content:
        raise SystemExit("STOP: Existing dataset differs")

    OUTPUT.write_text(content, encoding="utf-8")

    unique = len({row[1] for row in events})

    print("===== DATASET GENERATION SUMMARY =====")
    print("Dataset:", OUTPUT.name)
    print("Schema fields:", len(FIELDS))
    print("Test scenarios:", 8)
    print("Total records:", len(events))
    print("Unique connections:", unique)
    print("Duplicate records:", len(events) - unique)
    print("Distinct source IPs:", len({row[2] for row in events}))

    if len(events) != 80 or unique != 79:
        raise SystemExit("Unexpected dataset statistics")

    print("DATASET GENERATION SUCCESSFUL")


if __name__ == "__main__":
    main()
