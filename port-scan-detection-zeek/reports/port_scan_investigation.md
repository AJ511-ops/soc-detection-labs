# Network Port Scan Investigation Report

**Synthetic SOC exercise · 20 December 2026 · UTC**  
**Rule severity** Medium · **Disposition** Both simulated patterns detected

## 1. Executive summary

Two sources crossed different detection thresholds in the synthetic connection log. One contacted ten ports on a single host. The other contacted ten hosts on TCP port 443. Each sequence took 45 seconds.

The evidence supports a finding of suspected scanning. It cannot establish intent, authorization or compromise. No production systems were monitored.

## 2. Investigation objectives

- Distinguish vertical from horizontal activity using distinct destination counts.
- Check whether duplicate records, unrelated sources or expired events inflate counts.
- Identify legitimate activity that could trigger the same rules and recommend triage steps.

## 3. Environment and evidence

| Component | Details |
|---|---|
| Environment | Ubuntu 26.04.1 LTS, Python 3.14.4, Zeek 9.0.2 |
| Input | Synthetic TSV matching the 22-field Zeek connection log schema |
| Extraction | zeek-cut |
| Records | 80 rows, 79 unique connection IDs, one duplicate |
| Coverage | Nine source addresses across eight controlled scenarios |

A separate offline check used Zeek to process a bundled packet capture. The two findings below come from the generated TSV.

[Connection dataset](../datasets/synthetic_conn.tsv) · [Generator](../scripts/generate_dataset.py) · [Combined results](combined_validation.json)

**Dataset SHA-256**

`2e4346061e23827b5faa9e9d4aad517a0f87dda8895ac5afc85af7dd99cc10e1`

## 4. Detection methodology

The reader removes duplicate UIDs within the input, rejects conflicting values among extracted fields for the same UID and orders records by timestamp and UID. Both rules consider only TCP records with state `S0`, where no response was observed.

| Rule | Group by | Count distinct | Threshold |
|---|---|---|---|
| [Vertical](../detections/vertical_scan.py) | Source IP and destination IP | Destination ports | 10 |
| [Horizontal](../detections/horizontal_scan.py) | Source IP and destination port | Destination hosts | 10 |

Each group uses a rolling 60-second window. Before counting the current connection, the rule removes records aged 60 seconds or more. It reports a finding when the distinct count rises from below ten to ten.

## 5. Investigation timeline

All times are synthetic event times on 20 December 2026 in UTC.

| Time | Observation |
|---|---|
| 10:00:00 | First connection from 192.0.2.11 to 198.51.100.10 |
| 10:00:45 | Tenth distinct port reached the vertical threshold |
| 10:02:00 | First connection from 192.0.2.12 to TCP port 443 |
| 10:02:45 | Tenth distinct host reached the horizontal threshold |

## 6. Finding A — Suspected vertical port scan

Source `192.0.2.11` contacted `198.51.100.10` on TCP ports **8000–8009**. All ten connections were recorded as S0. Ten distinct ports in 45 seconds met the vertical threshold.

An authorized service inventory could produce this pattern. Check the source owner, approved targets and maintenance schedule before escalation.

## 7. Finding B — Suspected horizontal port scan

Source `192.0.2.12` contacted **ten hosts** from `198.51.100.20` through `198.51.100.29` on TCP port **443**. All ten connections were recorded as S0. The horizontal threshold was reached in 45 seconds.

A monitoring service checking unavailable endpoints could produce this pattern. Compare the destinations with the monitoring inventory and check for a shared outage.

## 8. False-positive assessment

| Test condition | Observed behavior |
|---|---|
| Authorized inventory interpretation | Vertical rule triggered |
| Failed health-check interpretation | Horizontal rule triggered |
| Repeated connections to one host and port | Neither rule triggered |
| Successful service connections | Vertical rule did not trigger |
| Successful health checks | Horizontal rule did not trigger |
| Mixed connection states | Vertical rule did not trigger |
| Independent monitoring sources | Horizontal rule did not trigger |
| Empty dataset | Neither rule triggered |

The first two tests reuse the positive examples under hypothetical benign interpretations. Authorization was never an input to the rules. These tests cannot estimate a production false-positive rate.

## 9. Recommended investigation procedure

1. Identify the source owner and confirm the system's expected role.
2. Check approved jobs, target scope and change windows against the event timeline.
3. Review firewall logs and sensor coverage to determine whether responses could have been missed.
4. Check endpoint, authentication and subsequent connection records for related activity.
5. Document the evidence and escalate unexplained activity according to local procedures. Base containment decisions on corroborating evidence and asset criticality.

## 10. Detection tuning recommendations

- Establish separate baselines for monitoring systems and user endpoints.
- Scope approved exceptions to the expected source, destinations, service and schedule. Review them regularly.
- Test rule changes against both positive and negative scenarios before deployment.

## 11. Validation results

| Check | Result |
|---|---:|
| [Vertical tests](../validation/test_vertical_scan.py) | 11/11 passed |
| [Horizontal tests](../validation/test_horizontal_scan.py) | 15/15 passed |
| [False-positive and edge-case tests](../validation/test_false_positives.py) | 8/8 passed |
| **Automated tests** | **34/34 passed** |
| [Combined scenario checks](../validation/combined_validation.py) | 8/8 passed |

The full dataset produced one vertical and one horizontal finding. Each scenario produced its expected counts, including zero findings in the six control scenarios. The combined checks are reported separately from the 34 automated tests.

## 12. Scope and limitations

The rules cover unanswered TCP attempts only. Other TCP states, UDP activity and activity below the per-group threshold fall outside their coverage. The application analyzes records offline and performs no automatic containment. Performance at production volume remains untested.

## 13. Conclusion

Both rules identified the intended patterns in the controlled dataset. A real investigation would need source ownership, authorization records and additional telemetry to distinguish reconnaissance from routine monitoring.
