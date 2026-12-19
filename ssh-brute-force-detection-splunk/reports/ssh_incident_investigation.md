# SSH investigation • Successful login after five failed attempts

**Case P01-001** · Synthetic SOC exercise · 16 December 2026 · All times in IST (UTC+05:30)

## Decision

**Review required.** At 15:34:20, lab-a accepted a password for demo-user from 192.0.2.10. The same source had recorded five distinct password failures for that account on that host in four minutes. The last failure was just 10 seconds before the success.

The sequence warrants investigation for possible password guessing. A legitimate user retrying a password could produce a similar pattern. The records establish a successful authentication but cannot identify the person behind it or establish unauthorized access. No live system was affected by this simulation.

## Evidence and timeline

The [source CSV](../datasets/ssh_p01_batch01.csv) contains seven rows for run `p01-r01` in dataset `ssh-synthetic-v1`. The timestamps below are converted from UTC. Every row shares the same source IP, destination host and username.

| Time | Event ID | Observed SSH activity | Unique failures so far |
|---|---|---|---:|
| 15:30:10 | ssh-001 | Password rejected | 1 |
| 15:31:10 | ssh-002 | Password rejected | 2 |
| 15:32:10 | ssh-003 | Password rejected. Two identical rows share this ID. | 3 |
| 15:33:10 | ssh-004 | Password rejected | 4 |
| 15:34:10 | ssh-005 | Password rejected. The rolling threshold was met. | 5 |
| 15:34:20 | ssh-006 | Password accepted | 5 |

**Why the duplicate matters.** Counting every row would have reached five failures at 15:33:10, one minute early. Counting the repeated ssh-003 once left six unique authentication attempts.

## How to reproduce the finding

1. In Splunk, select **All time** or a range covering the full sequence. The dashboard searches use index `soc_ssh`, source type `csv`, source `ssh_p01_batch01.csv` and run `p01-r01`.
2. Run the [duplicate check](../detections/04_duplicate_events.spl). Compare the [data quality results](../screenshots/02_data_quality_validation.png) against the seven source rows.
3. Run the [rolling detection](../detections/08_ssh_brute_force.spl). Expect five distinct failures over 240 seconds for the same source, host and user.
4. Run the [login correlation](../detections/09_success_after_failures.spl). A success qualifies when it occurs strictly after a qualifying failure and no more than 300 seconds later. The [observed result](../screenshots/20_successful_login_after_failures.png) shows one match with a 10-second gap.

[View the complete dashboard](../screenshots/21_complete_ssh_dashboard.png)

## Follow-up for a live investigation

| Question | Evidence to obtain | Decision it informs |
|---|---|---|
| Did the account owner expect this login? | Confirm through a trusted channel and compare VPN or device records for the same period. | Determine whether the source and timing fit the user's activity. |
| What happened after authentication? | Check host session logs for the connection associated with sshd PID 1506 and source port 50206. Review process, privilege and file activity during any matching session. | Assess impact and whether immediate escalation is needed. |
| Did the activity extend beyond this account? | Search other hosts and accounts for the source IP, then check other sources targeting demo-user. | Establish scope and identify related activity. |

If the owner denies the login or host evidence indicates abuse, escalate to incident response with the timeline and preserve relevant logs. Coordinate session termination and credential protection under the organization's response procedures. The synthetic dataset provides no post-login telemetry. No containment actions were performed.

## Separate scheduled alert test • 17 December 2026

Run `p01-311e9fdbb9ae` used 192.0.2.20 and contained only failures. The [scheduled alert](../screenshots/30_triggered_alert_investigation.png) fired at 19:32 after five distinct failures over 190 seconds. At 19:33 the [scheduler log](../screenshots/31_alert_throttling_validation.webp) recorded one qualifying result, zero alerts fired and one suppressed. This verifies suppression on the next run. The test did not measure when suppression expired.

See the [alert settings](../detections/alert_configuration.md) and [validation report](../validation/detection_validation.md) for test scope.
