# SSH Brute Force Alert Configuration

## Overview

Detects five or more unique SSH authentication failures
from the same source IP against the same username and
destination host within a rolling five-minute window.

## Detection Configuration

| Parameter | Value |
|---|---|
| Alert name | SOC - SSH Brute Force Detection |
| Platform | Splunk Enterprise |
| Index | soc_ssh |
| Source type | csv |
| Dataset ID | ssh-synthetic-v1 |
| Severity | High |
| Alert type | Scheduled |
| Cron expression | `* * * * *` |
| Execution frequency | Every minute |
| Earliest time | `-8m@m` |
| Latest time | `-2m@m` |
| Detection window | 5 minutes |
| Detection threshold | 5 unique failures |
| Trigger condition | Number of results > 0 |
| Trigger mode | For each result |
| Throttling | Enabled |
| Suppression duration | 5 minutes |
| Suppression fields | run_id, src_ip, dest_host, user |
| Alert action | Add to Triggered Alerts |
| Expiration | 24 hours |

## Detection Logic

1. Filter failed SSH authentication events.
2. Remove duplicate event IDs within each simulation run
   and authentication group.
3. Sort events chronologically.
4. Calculate failures within a rolling five-minute window.
5. Identify groups reaching five or more failures.
6. Evaluate qualifying events from the final minute
   of each scheduled search window.
7. Suppress repeated alerts for the same group.

## Validation Results

Test date: 17 December 2026

| Metric | Observed result |
|---|---|
| Raw events | 7 |
| Unique failures | 6 |
| Duplicate events | 1 |
| Source IP | 192.0.2.20 |
| Destination host | lab-a |
| Target username | demo-user |
| First alert | 19:32:00 IST |
| Repeated alert suppressed | 19:33:00 IST |
| Initial detection duration | 190 seconds |

## Evidence

- [Alert configuration](../screenshots/25_scheduled_alert_configuration.png)
- [Enabled alert](../screenshots/26_ssh_brute_force_alert_enabled.png)
- [Alert trigger](../screenshots/29_automatic_alert_triggered.png)
- [Investigation results](../screenshots/30_triggered_alert_investigation.png)
- [Throttling validation](../screenshots/31_alert_throttling_validation.webp)

## Detection Query

[Scheduled SSH brute-force detection](10_scheduled_ssh_brute_force_alert.spl)

## Limitations

- Validation uses synthetic authentication events.
- Detection is scoped to the laboratory dataset.
- Slow or distributed password guessing may evade this threshold.
- Events arriving beyond the configured delay may be missed.
- Legitimate repeated authentication failures may generate alerts.
- Detection alone does not establish account compromise.
