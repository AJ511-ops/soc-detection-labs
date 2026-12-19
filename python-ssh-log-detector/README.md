# Python SSH Log Detector

A standalone Python command-line application for analyzing SSH
authentication logs, detecting potential brute-force activity and
correlating successful logins following repeated authentication failures.

The application processes structured CSV events, removes duplicates,
applies configurable rolling-window detection and generates CSV and
JSON investigation reports.

Detection behavior was independently compared with Splunk Enterprise
using controlled synthetic authentication datasets.

## Project overview

| Property | Details |
|---|---|
| Language | Python 3.14.4 |
| Environment | Ubuntu Linux |
| Detection method | Rolling time window |
| Default threshold | 5 unique failures |
| Detection window | 300 seconds |
| Correlation window | 300 seconds |
| Automated tests | 151 passed |
| External Python dependencies | None |
| Validation platform | Splunk Enterprise |

## Key capabilities

- Structured CSV authentication log parsing
- UTC timestamp normalization
- IPv4 and IPv6 address validation
- Duplicate event handling
- Conflicting event quarantine
- Independent simulation-run isolation
- Rolling-window brute-force detection
- Successful login correlation
- Configurable detection thresholds
- CSV and JSON reporting
- Command-line execution
- Automated regression testing

## Detection results

Two synthetic authentication datasets were analyzed.

| Metric | Result |
|---|---:|
| Raw events | 14 |
| Valid events | 14 |
| Unique events | 12 |
| Duplicate events | 2 |
| Unique failures | 11 |
| Successful logins | 1 |
| Brute-force detection results | 3 |
| Successful login correlations | 1 |

### Interpreting the results

The three detection results represent two distinct authentication
bursts across separate simulation runs.

- The first burst generated one detection at five unique failures.
- The second burst generated two detections at five and six unique failures.

Each qualifying failure produces a detection result. The detector
does not apply alert throttling or consolidate results into incidents.

![Detection execution](screenshots/04_complete_detection_execution.png)

## Detection methodology

Authentication events are grouped using the following fields.

- dataset_id
- run_id
- src_ip
- dest_host
- user

Event identifiers are additionally used for duplicate detection.

A separate sliding window is maintained for each authentication
group using Python's `collections.deque`.

A detection is generated when five or more unique failures occur
within the configured rolling window.

Under the default configuration, a failure remains eligible while
`event_age < 300 seconds`. Events exactly 300 seconds old are removed
before the current failure is evaluated.

This boundary behavior was verified against Splunk Enterprise.

![Brute-force detection](screenshots/05_brute_force_detection_results.png)

## Successful login investigation

The original dataset contained five unique authentication failures
followed by successful authentication ten seconds later.

| Indicator | Observed value |
|---|---|
| Source IP | 192.0.2.10 |
| Destination host | lab-a |
| Username | demo-user |
| Failed attempts | 5 |
| Failure duration | 240 seconds |
| Success gap | 10 seconds |
| Investigation status | REVIEW REQUIRED |

![Successful login correlation](screenshots/06_successful_login_correlation.png)

The sequence warrants investigation. Authentication logs alone
cannot establish whether the successful login was unauthorized.

## Python vs Splunk validation

Independent testing identified a discrepancy at the exact
300-second rolling-window boundary.

The original Python implementation retained events exactly
300 seconds old. Splunk excluded these events during testing.

### Original discrepancy

![Original boundary discrepancy](screenshots/01_rolling_window_boundary_discrepancy.png)

### Corrective action

The expiration comparison was updated from `>` to `>=`.

Additional regression coverage was introduced to validate
the corrected boundary behavior.

| Boundary | Python | Splunk | Comparison |
|---|---|---|---|
| 299 seconds | Detected | Detected | Match |
| 300 seconds | Excluded | Excluded | Match |
| 301 seconds | Excluded | Excluded | Match |

![Corrected boundary validation](screenshots/02_rolling_window_boundary_corrected.png)

[Detailed Python vs Splunk comparison](validation/python_vs_splunk.md)

## Installation and execution

The detector uses Python's standard library and requires no
third-party Python packages or running Splunk instance.

The reproduction commands and end-to-end tests use the
[shared synthetic SSH datasets](../ssh-brute-force-detection-splunk/datasets/)
included in this repository. The detector can also process compatible
CSV files supplied independently.

Run the following commands from the `python-ssh-log-detector` directory.

### Display available options

    python3 -B main.py --help

![CLI help](screenshots/03_cli_help_menu.png)

### Analyze both synthetic SSH datasets

    python3 -B main.py --input ../ssh-brute-force-detection-splunk/datasets/ --output reports/

### Configure a custom detection threshold

    python3 -B main.py --input ../ssh-brute-force-detection-splunk/datasets/ --threshold 6 --output custom_reports/

![Custom threshold](screenshots/10_custom_threshold_validation.png)

### Execute automated tests

    python3 -B -m unittest discover -s tests -v

## Automated regression testing

| Test suite | Passed |
|---|---:|
| Log parser | 20 |
| Deduplication and isolation | 18 |
| Rolling detection | 26 |
| Successful login correlation | 25 |
| Report integrity and CSV safety | 24 |
| CLI validation | 25 |
| End-to-end validation | 13 |
| **Total** | **151** |

![Regression tests](screenshots/08_automated_regression_tests.png)

All documented automated tests passed in the tested environment.
Production-scale performance remains unverified.

## Input validation

The application validates authentication fields, IP addresses,
timestamps, CSV headers and command-line arguments.

![Input validation](screenshots/09_input_validation.png)

## Generated reports

- [Analysis summary](reports/analysis_summary.json)
- [Complete detection report](reports/detection_report.json)
- [Brute-force detections](reports/brute_force_detections.csv)
- [Successful login correlations](reports/success_correlations.csv)

![JSON analysis summary](screenshots/07_json_analysis_summary.png)

## Project structure

![Project structure](screenshots/11_project_structure.png)

| Directory | Purpose |
|---|---|
| src | Detection and reporting modules |
| tests | Automated regression test suites |
| reports | Generated analysis results |
| validation | Cross-platform comparison evidence |
| screenshots | Execution and validation evidence |
| docs | Technical documentation |

## Limitations

- Validation uses controlled synthetic authentication datasets.
- Distributed and low-frequency password guessing may evade detection.
- The application processes datasets in memory.
- Production-scale performance has not been evaluated.
- Python reports qualifying detection events without alert throttling.
- Successful authentication does not independently establish compromise.

## Future improvements

- Native Linux authentication log parsing
- Streaming log processing
- Configurable alert suppression
- Distributed authentication attack detection
- Password-spraying detection
- Additional SIEM integrations

## Supporting documentation

- [Technical guide](docs/technical_guide.md)
- [Python vs Splunk validation](validation/python_vs_splunk.md)
- [Related project — SSH Brute-Force Detection in Splunk](../ssh-brute-force-detection-splunk/README.md)

## Disclaimer

This project uses synthetic authentication data for defensive
security monitoring, detection engineering and educational purposes.
