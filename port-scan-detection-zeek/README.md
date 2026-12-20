# Port Scan Detection Using Zeek

In a synthetic Zeek connection log, two sources each made ten unanswered TCP connection attempts in 45 seconds. One contacted **ten ports on a single host**. The other contacted **one port on ten hosts**. This lab uses Python to distinguish those patterns in Zeek connection logs and shows why an analyst needs context before escalating either finding.

[Investigation report](reports/port_scan_investigation.md) · [Technical guide](docs/technical_guide.md) · [Validation results](reports/combined_validation.json)

## Findings

| Pattern | Source | Destinations | UTC on 20 December 2026 |
|---|---|---|---|
| [Vertical](screenshots/05_vertical_scan_detection.png) | 192.0.2.11 | 198.51.100.10 on TCP ports 8000–8009 | 10:00:00–10:00:45 |
| [Horizontal](screenshots/06_horizontal_scan_detection.png) | 192.0.2.12 | 198.51.100.20–29 on TCP port 443 | 10:02:00–10:02:45 |

Both findings have **medium** severity under the lab rules. An approved service inventory or failed health checks could produce the same observations. An analyst would check the source owner, scheduled jobs and firewall records before deciding whether to escalate.

## How the rules work

The reader uses `zeek-cut` to extract connection records. It removes duplicate connection IDs, sorts events by time and passes them to two Python rules. Both examine TCP records in state `S0`, where no response was observed.

- The [vertical rule](detections/vertical_scan.py) counts distinct destination ports for each source and destination IP pair.
- The [horizontal rule](detections/horizontal_scan.py) counts distinct destination IPs for each source IP and destination port.

Each rule reports a crossing when the count rises from below ten to ten in a rolling 60-second window. Repeated attempts to the same endpoint cannot increase the distinct count.

## What the tests established

The [synthetic dataset](datasets/synthetic_conn.tsv) contains 80 records and 79 unique connections. Each rule identified its intended scenario. Neither rule triggered in the six controls, which cover below-threshold activity, retries, window expiry, independent sources and a duplicate record.

![Eight scenario results and full-dataset detection totals](screenshots/07_combined_detection_validation.png)

The [34 automated tests](screenshots/08_automated_regression_tests.png) passed. They include checks at 59, 60 and 61 seconds. The eight combined scenarios are a separate check using the same dataset.

## Reproduce the analysis

The [tested environment](screenshots/01_zeek_environment.png) used Ubuntu 26.04.1 LTS, Python 3.14.4 and Zeek 9.0.2. The reader expects the executable at `/opt/zeek/bin/zeek-cut`. Python uses only the standard library.

From the repository root, run the following commands. The final command regenerates the combined JSON report.

```bash
cd port-scan-detection-zeek
python3 -B -m detections.vertical_scan
python3 -B -m detections.horizontal_scan
python3 -B -m unittest discover -s validation -v
python3 -B -m validation.combined_validation
```

## Evidence and scope

The [offline packet capture check](screenshots/02_offline_pcap_analysis.png) verified that Zeek could generate connection logs. The two findings above came from [generated records](scripts/generate_dataset.py) matching the observed 22-field schema. See the [integrity check](screenshots/03_dataset_integrity.png) and [extracted records](screenshots/04_zeek_connection_analysis.png).

These rules exclude UDP and TCP states other than S0. Slow or distributed activity may stay below the threshold. The lab did not measure production accuracy, throughput or live alert delivery.
