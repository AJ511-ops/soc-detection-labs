# Python SSH Log Detector — Technical Guide

## 1. Purpose

This document describes the architecture, implementation,
configuration and validation of the Python SSH Log Detector.

The application processes structured SSH authentication events
and identifies suspicious authentication patterns using
configurable detection and correlation rules.

## 2. Development environment

| Component | Specification |
|---|---|
| Operating system | Ubuntu Linux |
| Python version tested | 3.14.4 |
| External dependencies | None |
| Testing framework | unittest |
| Input format | CSV |
| Output formats | CSV and JSON |
| Internal timezone | UTC |
| Reference SIEM | Splunk Enterprise 10.6.2.5 |

## 3. Application architecture

| Module | Responsibility |
|---|---|
| main.py | Command-line interface and execution control |
| src/log_parser.py | Parsing, normalization and validation |
| src/detector.py | Deduplication and conflict handling |
| src/rolling_detector.py | Rolling-window failure detection |
| src/correlation.py | Successful login correlation |
| src/reporting.py | CSV and JSON report generation |

### Processing sequence

1. Validate command-line arguments.
2. Discover input CSV files.
3. Parse authentication records.
4. Validate required fields.
5. Normalize timestamps and IP addresses.
6. Identify duplicate and conflicting events.
7. Process events chronologically.
8. Detect repeated authentication failures.
9. Correlate subsequent successful logins.
10. Generate structured reports.

## 4. Input data specification

The application expects UTF-8 CSV files containing a header row.

UTF-8 files containing a byte order mark are supported.

| Field | Description |
|---|---|
| event_time | Timezone-aware authentication timestamp |
| dataset_id | Dataset identifier |
| run_id | Independent simulation identifier |
| event_id | Authentication event identifier |
| src_ip | IPv4 or IPv6 source address |
| dest_host | Destination system |
| user | Target username |
| result | Authentication result |
| message | Original synthetic log message |

### Supported authentication results

- failure
- success

Authentication result values are normalized to lowercase.

Required fields cannot be empty or contain only whitespace.

The parser rejects invalid IP addresses, missing required fields,
invalid authentication results and timestamps without timezone
information.

Structural CSV errors may terminate processing.

## 5. Timestamp normalization

Timezone-aware timestamps are converted to UTC before analysis.

Example input

    2026-12-16T15:30:10+05:30

Normalized output

    2026-12-16T10:00:10Z

UTC normalization allows authentication events originating
from different timezone offsets to be compared consistently.

Events are ordered by normalized timestamp and event identifier.

The event identifier provides deterministic ordering when
timestamps match. It cannot independently establish the actual
sequence of simultaneous events.

## 6. Duplicate event handling

The application identifies authentication groups using:

    dataset_id
    run_id
    src_ip
    dest_host
    user

The event_id field is added to this group to establish
the complete event identity.

Including dataset and simulation identifiers prevents unrelated
test runs from being combined when event identifiers are reused.

### Duplicate handling policy

| Condition | Action |
|---|---|
| Unique authentication event | Retain |
| Identical normalized event | Retain one copy |
| Same identity with conflicting data | Exclude conflicting group |
| Same event ID in different runs | Process independently |
| Same event ID across different hosts | Process independently |

Conflicting records are excluded from detection processing.

The summary records the number of conflicting groups.
Individual conflicting records are not exported to the
standard reports.

## 7. Rolling brute-force detection

### Default configuration

| Parameter | Value |
|---|---|
| Failure threshold | 5 |
| Window duration | 300 seconds |
| Severity | HIGH |
| Data structure | collections.deque |

A separate queue of failure timestamps is maintained for
each authentication group.

For every failed authentication event, the algorithm:

1. Identifies the associated authentication group.
2. Removes timestamps outside the rolling window.
3. Appends the current failure timestamp.
4. Calculates the number of active failures.
5. Generates a detection when the threshold is reached.
6. Calculates the duration between the earliest retained
   failure and the current event.

### Window expiration

The application uses the following expiration condition.

    current_time - oldest_failure >= window

This produces the following behavior.

| Event age | Included in window |
|---|---|
| 299 seconds | Yes |
| 300 seconds | No |
| 301 seconds | No |

The condition was corrected after independent comparison
against Splunk's streamstats behavior.

### Multiple detections

A qualifying failure generates a detection whenever the
active failure count meets or exceeds the configured threshold.

Six qualifying failures can therefore generate two detection rows
with a threshold of five.

The application does not implement scheduled alert throttling.

### Computational complexity

| Operation | Complexity |
|---|---|
| Chronological sorting | O(n log n) |
| Average dictionary lookup | O(1) |
| Queue insertion | O(1) |
| Queue removal | O(1) |
| Rolling-window processing after sorting | O(n) |
| Overall processing | O(n log n) |
| Overall memory usage | O(n) |

The queue-based approach avoids repeatedly scanning all previous
authentication events.

The current implementation loads datasets into memory and
performs additional sorting during correlation.

Performance at production scale remains unverified.

## 8. Successful login correlation

The application tracks the latest qualifying failure sequence
for each authentication group.

A successful authentication is correlated when:

- The authentication group matches.
- A qualifying failure sequence exists.
- The success occurs after the qualifying failure.
- The elapsed time is within the configured correlation interval.

### Default correlation condition

    0 < gap_seconds <= 300

| Time difference | Expected result |
|---|---|
| 0 seconds | Excluded |
| 1 second | Correlated |
| 10 seconds | Correlated |
| 300 seconds | Correlated |
| 301 seconds | Excluded |

A successful authentication does not reset the rolling
failure queue in the current implementation.

Multiple successful logins may reference the same qualifying
failure sequence.

Correlated results receive the investigation status
REVIEW REQUIRED.

This status indicates activity requiring further investigation.

## 9. Command-line interface

Display available arguments.

    python3 -B main.py --help

Analyze a directory.

    python3 -B main.py --input ../ssh-brute-force-detection-splunk/datasets/

Analyze a single CSV file.

    python3 -B main.py --input ../ssh-brute-force-detection-splunk/datasets/ssh_p01_batch01.csv --output single_run_reports/

### Supported arguments

| Argument | Default | Purpose |
|---|---|---|
| --input | Required | CSV file or directory |
| --output | reports | Report destination |
| --threshold | 5 | Minimum authentication failures |
| --window | 300 | Rolling window in seconds |
| --correlation-window | 300 | Correlation interval in seconds |
| --help | Optional | Display usage information |

Numeric arguments must be positive integers.

Directory discovery processes CSV files directly inside the
specified directory.

Use a separate output directory when preserving earlier reports.
Existing report files with matching names are overwritten.

## 10. Exit codes and error handling

| Code | Meaning |
|---|---|
| 0 | Successful execution or help displayed |
| 1 | Processing failure |
| 2 | Invalid arguments or analysis completed with warnings |

Examples of processing failures include:

- Missing input files
- Unsupported file types
- Empty input directories
- Invalid CSV headers
- No usable authentication events
- Conflicting input and output directories

Analysis may continue when individual invalid records are
encountered and valid events remain available.

Completed analyses containing rejected records or conflicting
groups return exit code 2.

Review terminal messages to distinguish warnings from
command-line argument errors.

## 11. Report generation

The application generates four report files.

| Report | Contents |
|---|---|
| analysis_summary.json | Processing statistics and configuration |
| detection_report.json | Combined detection and correlation evidence |
| brute_force_detections.csv | Individual brute-force detection records |
| success_correlations.csv | Suspicious successful authentication records |

### Reporting controls

- UTC ISO 8601 timestamp formatting
- Consistent CSV headers
- UTF-8 encoding
- JSON serialization validation
- Rejection of non-finite JSON numbers
- Basic spreadsheet formula-prefix protection
- Preservation of normalized values in JSON reports

CSV formula-prefix handling reduces common spreadsheet
interpretation risks. Spreadsheet behavior may vary between
applications.

Reports contain the analysis results of the current execution.
Check the exit code before relying on generated reports because
failed executions may leave previous output files in place.

## 12. Automated regression testing

Execute the complete suite from the project directory.

    python3 -B -m unittest discover -s tests -v

| Test module | Test count |
|---|---:|
| test_01_log_parser.py | 20 |
| test_02_deduplication.py | 18 |
| test_03_rolling_detection.py | 26 |
| test_04_correlation.py | 25 |
| test_05_reporting.py | 24 |
| test_06_cli.py | 25 |
| test_07_end_to_end.py | 13 |
| Total | 151 |

All 151 documented automated tests passed during validation.

Testing included:

- Positive and negative detection scenarios
- Invalid authentication records
- Duplicate and conflicting records
- Independent simulation runs
- Rolling-window boundaries
- Multiple authentication bursts
- Correlation time boundaries
- Report integrity
- Command-line error handling
- Original dataset integrity
- End-to-end processing

Temporary test files are isolated using Python's
TemporaryDirectory functionality where filesystem access
is required.

The end-to-end suite requires the original Splunk SSH datasets
to remain available in the sibling project directory.

## 13. Cross-platform validation

The application was compared with detection results recorded
from Splunk Enterprise.

The validation identified an initial difference at the exact
300-second rolling-window boundary.

The Python expiration condition was corrected and independently
retested.

All three investigated rolling-window boundary scenarios matched
the recorded Splunk results after correction.

The Python application generates qualifying detection records.
Splunk additionally applies scheduled alert execution and
suppression policies.

The two implementations also differ in their handling of
conflicting event identities.

[Detailed comparison report](../validation/python_vs_splunk.md)

## 14. Security and privacy considerations

- The project uses synthetic authentication records.
- Real credentials are unnecessary for execution.
- Input records undergo field validation.
- Screenshots are reviewed for personal information.
- Private backups are maintained outside the repository.
- Original datasets are preserved during analysis.
- Detection evidence is retained in structured reports.

## 15. Known limitations

- Batch-oriented processing
- Memory usage increases with dataset size
- No live log collection
- No automated account containment
- No notification throttling
- Limited visibility into post-authentication behavior
- Dependence on stable event identifiers
- Potential evasion by distributed or low-frequency activity
- Production-scale reliability remains unverified

## 16. Related resources

- [Project README](../README.md)
- [Python vs Splunk comparison](../validation/python_vs_splunk.md)
- [Original Splunk project](../../ssh-brute-force-detection-splunk/README.md)
- [Automated test evidence](../screenshots/08_automated_regression_tests.png)
