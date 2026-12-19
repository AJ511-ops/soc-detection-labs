# SSH detection comparison | Python and Splunk

**18 December 2026 · Python 3.14.4 · Splunk Enterprise 10.6.2.5**

The corrected Python detector matched Splunk in all three rolling-window tests. At exactly 300 seconds, both counted four failures and produced no detection. The two synthetic SSH datasets also reproduced the expected authentication sequences. Python reports every qualifying failure. Splunk separately decides whether to fire an alert.

## The five-minute boundary

Each source IP generated five unique failures against `demo-user` on `lab-a`. The first four occurred at offsets 0, 60, 120 and 180 seconds. The fifth occurred at the offset shown below. Each count and duration refers to the failures still inside the window at that fifth event.

| Source IP | Fifth event | Splunk count | Python count | Splunk duration | Python duration | Both detectors |
|---|---:|---:|---:|---:|---:|---|
| 192.0.2.41 | 299 s | 5 | 5 | 299 s | 299 s | Detected |
| 192.0.2.42 | 300 s | 4 | 4 | 240 s | 240 s | No detection |
| 192.0.2.43 | 301 s | 4 | 4 | 241 s | 241 s | No detection |

The original Python implementation removed failures only when their age exceeded 300 seconds. That kept the event at offset zero for one extra boundary case. Splunk excluded it at 300 seconds, leaving the event at 60 seconds as the earliest remaining failure. This explains the 240-second duration.

In `src/rolling_detector.py`, changing the expiry check from `> window` to `>= window` made the interval (t − 300 s, t]. The current failure counts. A failure exactly five minutes old expires.

The separate successful-login rule still accepts a gap greater than zero and up to 300 seconds after the latest qualifying failure. This measures elapsed time between a qualifying failure and a later success.

## Evidence and method

The initial Splunk search calculated a Python expectation in SPL. The follow-up comparison ran the Python detector independently and compared its results against the recorded Splunk values. A diagnostic threshold of one exposed counts and durations for all three groups. The detection decision used five failures.

The revised Python regression suite passed **151 tests in 1.464 seconds**. The suite covers the 299-, 300- and 301-second rolling boundaries. The timed run measures test execution only.

## SSH dataset replay

| Measure | Original authentication sequence | Scheduled alert replay |
|---|---|---|
| Run ID | p01-r01 | p01-311e9fdbb9ae |
| Source IP | 192.0.2.10 | 192.0.2.20 |
| Raw rows / duplicates | 7 / 1 | 7 / 1 |
| Unique failures / successes | 5 / 1 | 6 / 0 |
| Time to fifth failure | 240 s | 190 s |
| Python detection rows | 1 | 2 |
| Correlated logins | 1, after 10 s | 0 |

The original sequence reached five failures at 10:04:10 UTC on 16 December. A successful login followed at 10:04:20 UTC. This warrants investigation. The synthetic records cannot establish who logged in or what happened afterward.

In the 17 December replay, the fifth and sixth failures occurred at 19:29:20 and 19:30:10 IST. Python returned both qualifying events. At 19:32 IST the scheduled Splunk search produced one result and fired one alert. At 19:33 IST the next search produced one result and suppressed it. The five-minute throttle grouped results by run, source IP, destination host and username. The scheduler times include the configured search delay.

**Across both datasets**, Python processed 14 rows, removed two duplicates, retained 11 failures and one success, and returned three detection rows and one correlated login.

## Reproduce the Python checks

Run from the `python-ssh-log-detector` directory with `ssh-brute-force-detection-splunk` alongside it. The second command refreshes the four generated reports in the reports directory.

```bash
python3 -B -m unittest discover -s tests -v
python3 -B main.py --input ../ssh-brute-force-detection-splunk/datasets/ --output reports/
```

## Scope and limitations

The tests use synthetic records. Python performs offline analysis without scheduled alert suppression. Conflicting records sharing an identity are quarantined by Python, while the scheduled SPL selects the earliest failure per key. The fixtures contain no conflicts. Production throughput, late arrivals, suppression expiry and full cross-platform equivalence remain unverified.

[Splunk validation results](https://github.com/AJ511-ops/soc-detection-labs/blob/main/ssh-brute-force-detection-splunk/validation/detection_validation.md) · [Alert configuration](https://github.com/AJ511-ops/soc-detection-labs/blob/main/ssh-brute-force-detection-splunk/detections/alert_configuration.md) · [Scheduler evidence](https://github.com/AJ511-ops/soc-detection-labs/blob/main/ssh-brute-force-detection-splunk/screenshots/31_alert_throttling_validation.webp)
