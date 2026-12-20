# Reproducing the Zeek connection analysis

## Evidence sources

The lab used two inputs for different purposes.

| Input | Purpose | Expected observation |
|---|---|---|
| Bundled Zeek sample, `bittorrent/tracker.pcap` | Verify offline log generation and inspect the schema | One TCP connection in state SF |
| [Synthetic TSV](../datasets/synthetic_conn.tsv) | Exercise the two rules with known outcomes | One vertical and one horizontal finding |

Run the examples from the project directory. The detector reads the committed TSV directly. Replaying the sample capture is optional.

## Check the offline reader

This check uses the sample shipped in the lab's Zeek test-data package. The subshell writes logs in a temporary directory and removes them on exit. The example uses `-C` to skip packet checksum validation for this sample.

```bash
(
  set -e
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  cd "$work"
  /opt/zeek/bin/zeek -C -r /opt/zeek/share/btest/data/pcaps/bittorrent/tracker.pcap
  /opt/zeek/bin/zeek-cut id.orig_h id.resp_h id.resp_p proto conn_state < conn.log
)
```

## Verify the synthetic input

The [generator](../scripts/generate_dataset.py) produced the sample events. Compare the digest below before running the [combined validator](../validation/combined_validation.py).

```bash
sha256sum datasets/synthetic_conn.tsv
/opt/zeek/bin/zeek-cut ts uid id.orig_h id.resp_h id.resp_p proto conn_state < datasets/synthetic_conn.tsv | head -20
```

Expected SHA-256

`2e4346061e23827b5faa9e9d4aad517a0f87dda8895ac5afc85af7dd99cc10e1`

## Field mapping

| Field | Use |
|---|---|
| `ts` | Connection start time in Unix seconds, displayed in UTC for investigation |
| `uid` | Deduplication within the input file and tie-breaking for equal timestamps |
| `id.orig_h` | Source IP, part of both grouping keys |
| `id.resp_h` | Destination IP, fixed in the vertical rule and counted in the horizontal rule |
| `id.resp_p` | Destination port, counted in the vertical rule and fixed in the horizontal rule |
| `proto`, `conn_state` | Eligibility filters for TCP and S0 |

The [reader](../detections/vertical_scan.py) compares the seven extracted fields when a UID repeats. Identical extracted records collapse to one. Conflicting extracted records raise an error. The [horizontal module](../detections/horizontal_scan.py) imports the same reader. Use the module commands in the [README](../README.md) so that relative imports resolve.

Scenario IDs are embedded in the synthetic UIDs for test selection. The detector groups traffic using network fields. Its classification does not depend on the scenario labels.

## Rolling window and repeated findings

At time `t`, each rule keeps events in `(t - 60, t]`. A queue stores timestamps and destination values. A counter records how many times each value appears in the active window. When an old record expires, a value remains eligible if another occurrence is still present.

For example, if ten distinct ports are contacted at offsets 0, 5, 10, 15, 20, 25, 30, 35, 40 and 60 seconds, the event at zero expires before the tenth connection is counted. Only nine ports remain. Moving the last event to 59 seconds produces a finding.

Additional connections while the count remains above threshold do not generate another finding. Once expiry brings the count below ten, a later crossing can generate a new finding. The recorded count and duration describe the crossing, not the entire period of activity.

## Expected and observed results

The [combined run](../reports/combined_validation.json) matched these expectations for all eight cases.

| Case | Input | Vertical | Horizontal |
|---|---|---:|---:|
| T01 | Ten ports on one host in 45 seconds | 1 | 0 |
| T02 | Ten hosts on TCP 443 in 45 seconds | 0 | 1 |
| T03 | Nine ports | 0 | 0 |
| T04 | Nine hosts | 0 | 0 |
| T05 | Twelve attempts to the same endpoint | 0 | 0 |
| T06 | Ten ports over 63 seconds | 0 | 0 |
| T07 | Ten ports split across two sources | 0 | 0 |
| T08 | Nine unique ports and one duplicate record | 0 | 0 |

The regression suite contains [11 vertical tests](../validation/test_vertical_scan.py), [15 horizontal tests](../validation/test_horizontal_scan.py) and [eight interpretation and edge-case tests](../validation/test_false_positives.py). The benign interpretations reuse existing patterns. They show why a rule match alone cannot establish authorization. They provide no estimate of a real-world false-positive rate.

## Investigation handoff

Preserve the UTC interval, source, destination set, rule settings and dataset digest. Compare the findings with the asset inventory, approved monitoring schedules and available firewall or endpoint evidence. The [investigation report](../reports/port_scan_investigation.md) records the timeline and proposed triage steps.
