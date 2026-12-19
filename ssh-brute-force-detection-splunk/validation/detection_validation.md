# SSH Detection Validation Report

## Objective

Evaluate the accuracy and reliability of SSH authentication
detection logic using controlled synthetic authentication events.

## Test Environment

| Component | Configuration |
|---|---|
| SIEM | Splunk Enterprise 10.6.2.5 |
| Operating system | Ubuntu 26.04.1 LTS |
| Index | soc_ssh |
| Source type | csv |
| Dataset | ssh-synthetic-v1 |
| Detection threshold | 5 unique failures |
| Rolling window | 5 minutes |
| Correlation window | 300 seconds |
| Alert suppression | 5 minutes |

## 1. Data Quality Validation

| Metric | Expected | Observed | Status |
|---|---:|---:|---|
| Raw events | 7 | 7 | PASS |
| Unique authentication events | 6 | 6 | PASS |
| Unique failures | 5 | 5 | PASS |
| Successful logins | 1 | 1 | PASS |
| Duplicate events | 1 | 1 | PASS |

## 2. Brute-Force Detection Regression

| ID | Test scenario | Expected outcome | Status |
|---|---|---|---|
| T01 | Five unique failures | Detection | PASS |
| T02 | Four unique failures | No detection | PASS |
| T03 | Failures across different hosts | No detection | PASS |
| T04 | Failures across different users | No detection | PASS |
| T05 | Failures outside rolling window | No detection | PASS |

## 3. Authentication Correlation Regression

The following tests evaluated the single-burst correlation
test harness.

| ID | Test scenario | Expected outcome | Status |
|---|---|---|---|
| T06 | Success after repeated failures | Correlate | PASS |
| T07 | Different destination host | No correlation | PASS |
| T08 | Different username | No correlation | PASS |
| T09 | Different source IP | No correlation | PASS |
| T10 | Equal failure and success timestamps | Ambiguous ordering | PASS |
| T11 | Success after 300 seconds | Correlate | PASS |
| T12 | Success after 301 seconds | No correlation | PASS |
| T13 | Success before qualifying failure | No correlation | PASS |

The final dashboard correlation query was separately
validated against the original positive dataset.
Additional revised-query tests are documented in Section 8.

## 4. Fixed Window vs Rolling Window

The initial fixed-window detection missed a simulated burst
when authentication failures crossed a time-bucket boundary.

The revised detection uses chronological ordering and
streamstats with a rolling five-minute window.

The revised search detected all five qualifying failures
in the boundary-crossing test.

## 5. Scheduled Alert Validation

Test date: 17 December 2026

Simulation run: p01-311e9fdbb9ae

| Time (IST) | Results | Fired | Suppressed | Status |
|---|---:|---:|---:|---|
| 19:31 | 0 | 0 | 0 | PASS |
| 19:32 | 1 | 1 | 0 | PASS |
| 19:33 | 1 | 0 | 1 | PASS |
| 19:34 | 0 | 0 | 0 | PASS |
| 19:35 | 0 | 0 | 0 | PASS |

Splunk scheduler logs confirmed successful execution,
automatic alert triggering and suppression of the
subsequent qualifying result.

## 6. Supporting Evidence

- [Data quality validation](../screenshots/02_data_quality_validation.png)
- [Fixed-window false negative](../screenshots/07_fixed_window_false_negative.png)
- [Rolling-window detection](../screenshots/08_rolling_window_detection.png)
- [Detection regression](../screenshots/09_ssh_v2_regression.png)
- [Correlation regression](../screenshots/10_ssh_correlation_regression.png)
- [Dashboard](../screenshots/21_complete_ssh_dashboard.png)
- [Alert ingestion validation](../screenshots/28_alert_test_ingestion_validation.png)
- [Automatic alert](../screenshots/29_automatic_alert_triggered.png)
- [Alert investigation](../screenshots/30_triggered_alert_investigation.png)
- [Throttling validation](../screenshots/31_alert_throttling_validation.webp)

## 7. Limitations

- Testing was conducted using synthetic authentication logs.
- Production-scale performance has not been evaluated.
- Distributed and low-frequency attacks require additional detection logic.
- Alert suppression expiry requires separate validation.
- More complex overlapping authentication bursts remain untested.
- Successful authentication alone does not establish compromise.

## 8. Additional Correlation Tests

### T14 - Multiple Authentication Bursts

Two independent authentication bursts involving the same
source IP, destination host and username were simulated.

| Burst | Failures | Success gap | Result |
|---|---:|---:|---|
| First | 5 | 10 seconds | PASS |
| Second | 5 | 20 seconds | PASS |

Both sequences were independently correlated.

### T15 - Correlation Boundary Validation

| Scenario | Expected | Observed | Result |
|---|---|---|---|
| 0 seconds | Excluded | Excluded | PASS |
| 300 seconds | Detected | Detected | PASS |
| 301 seconds | Excluded | Excluded | PASS |

The tested correlation interval is greater than zero
and less than or equal to 300 seconds.

### Supporting Evidence

- [Multiple burst correlation](../screenshots/32_multiple_burst_correlation.png)
- [Boundary validation](../screenshots/33_correlation_boundary_validation.png)

## 9. Validation Summary

All 15 documented test cases passed within their
respective test scopes.

The results demonstrate successful detection and
correlation against controlled synthetic datasets.

Production-scale reliability and complete regression
of the revised correlation query remain unverified.
