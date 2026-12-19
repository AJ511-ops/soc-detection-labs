import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

# Unique simulation identifier
run_id = f"p01-{uuid4().hex[:12]}"

# Allow time for manual CSV ingestion
now = datetime.now(timezone.utc)
base = now.replace(second=0, microsecond=0) + timedelta(minutes=2)

# Output location
output_dir = Path.home() / "Downloads"
output_dir.mkdir(parents=True, exist_ok=True)
output_file = output_dir / f"ssh_alert_{run_id}.csv"

fields = [
    "event_time",
    "dataset_id",
    "run_id",
    "event_id",
    "src_ip",
    "dest_host",
    "user",
    "result",
    "message"
]

events = []

# Six unique synthetic authentication failures
offsets = [10, 60, 120, 160, 200, 250]

for number, offset in enumerate(offsets, start=1):
    timestamp = base + timedelta(seconds=offset)

    event = [
        timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ssh-synthetic-v1",
        run_id,
        f"ssh-{number:03d}",
        "192.0.2.20",
        "lab-a",
        "demo-user",
        "failure",
        "Synthetic SSH authentication failure"
    ]

    events.append(event)

    # Intentional duplicate for validation
    if number == 3:
        events.append(event.copy())

with output_file.open("x", newline="", encoding="utf-8") as file:
    writer = csv.writer(file)
    writer.writerow(fields)
    writer.writerows(events)

print("Synthetic SSH test data generated")
print("Run ID:", run_id)
print("File:", output_file)
print("Total events:", len(events))
print("Unique failures:", len(offsets))
print("Duplicate events: 1")
print("Expected alert check:",
      (base + timedelta(minutes=6)).astimezone())
print("Expected throttle check:",
      (base + timedelta(minutes=7)).astimezone())
