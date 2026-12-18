# SSH brute-force detection and login correlation in Splunk

Five failed SSH password attempts against `demo-user` on `lab-a` were followed by a successful login **10 seconds later**. This lab uses synthetic events to investigate that sequence, test a rolling detection window and verify that Splunk suppresses a repeated alert.

**Finding** · The login warrants review. The authentication records alone cannot establish who logged in or whether the activity was authorized.

[Investigation report](reports/ssh_incident_investigation.md) · [Detection tests](validation/detection_validation.md) · [Alert settings](detections/alert_configuration.md) · [Dashboard JSON](dashboards/ssh-dashboard-09-panels.json)

![Splunk dashboard showing six unique attempts, five failures, one success, one duplicate and the two detection tables](screenshots/21_complete_ssh_dashboard.png)

## What the tests showed

| Question | Observation | Evidence |
|---|---|---|
| Can a duplicate change when the alert threshold is reached? | Counting the repeated `ssh-003` twice would have reached five failures one minute early. Deduplication left five failures and one success. | [Data quality](screenshots/02_data_quality_validation.png) |
| Can a fixed window miss a burst? | Shifting the same five failures across a bucket boundary split them into groups of three and two. A rolling five-minute window caught all five over 240 seconds. | [Fixed window](screenshots/07_fixed_window_false_negative.png) · [Rolling window](screenshots/08_rolling_window_detection.png) |
| Can the same account produce two separate findings? | Two bursts for the same source, host and account produced distinct success gaps of 10 and 20 seconds. | [Multiple bursts](screenshots/32_multiple_burst_correlation.png) |
| Which success times qualify? | A gap of 300 seconds qualified. Gaps of 0 and 301 seconds were excluded. | [Boundary test](screenshots/33_correlation_boundary_validation.png) |
| Did the scheduled search run a second time? | At 19:33 IST it returned one result, fired zero alerts and suppressed one. The previous run had fired once. | [Trigger history](screenshots/29_automatic_alert_triggered.png) · [Scheduler logs](screenshots/31_alert_throttling_validation.webp) |

## Reproduce the dashboard

The lab used Splunk Enterprise 10.6.2.5 on Ubuntu and synthetic CSV data. No SSH connections or real credentials are required.

1. Create the `soc_ssh` index in a lab instance. Upload [ssh_p01_batch01.csv](datasets/ssh_p01_batch01.csv) once, preserving its filename. Select source type `csv` and host `lab-a`. Verify that Splunk parses the UTC `event_time` values as event timestamps.
2. Create a Dashboard Studio dashboard with a grid layout. Paste the [nine-panel definition](dashboards/ssh-dashboard-09-panels.json) into the dashboard source editor and save.
3. Select **All time**. The saved default covers the last 24 hours, which can exclude the historical data. All nine searches filter on `source="ssh_p01_batch01.csv"` and `run_id="p01-r01"`.
4. Check the four totals. Expect **6 unique attempts, 5 failures, 1 success and 1 duplicate**. The duplicate is an extra CSV row, outside the six unique attempts.

To inspect the sequence directly, run this search with **All time** selected. The `copies` column preserves evidence of the duplicate.

```spl
index=soc_ssh sourcetype=csv source="ssh_p01_batch01.csv" run_id="p01-r01"
| stats min(_time) AS _time count AS copies BY event_id src_ip dest_host user result
| sort 0 _time event_id
| table _time event_id src_ip dest_host user result copies
```

### Detection logic

- [Repeated failures](detections/08_ssh_brute_force.spl) groups events by source IP, destination host and username. It removes duplicate IDs, orders events by time and uses a rolling five-minute count to flag five or more failures.
- [Login correlation](detections/09_success_after_failures.spl) looks for a success in the same group after a qualifying failure. The accepted gap is `0 < gap_seconds <= 300`. The table marks matches for analyst review.
- [Scheduled detection](detections/10_scheduled_ssh_brute_force_alert.spl) searches the synthetic dataset across runs. It includes `run_id` in the grouping keys so independent simulations cannot combine to reach the threshold. This alert can fire on failures alone.

## Reproduce the scheduled alert test

The [archived replay](datasets/ssh_alert_p01-311e9fdbb9ae.csv) is a separate, failure-only run from 17 December 2026. It used `192.0.2.20`. The dashboard case used `192.0.2.10` on 16 December. The replay does not change the historical dashboard.

1. Configure the [scheduled search](detections/10_scheduled_ssh_brute_force_alert.spl) using the [alert settings](detections/alert_configuration.md). The lab ran it every minute with a two-minute delay. The final minute of each search selects new qualifying events. The preceding five minutes provide context.
2. With the alert enabled and the upload screen ready, run `python3 scripts/ssh_alert_test.py` from this directory. The script writes a fresh CSV with a unique run ID to `~/Downloads`. It intentionally generates future-dated timestamps to allow time for upload.
3. Upload that new file once with the same index, source type and host. Finish indexing before the first printed alert check. Use the generated run ID to verify seven rows and six unique failures after the event times have passed.
4. Compare trigger history with scheduler records. The expected first run fires on five unique failures. The next qualifying run should be suppressed for the same run, source, host and user. A single entry in trigger history alone cannot verify suppression.

For a fresh test, run this after both checks. Adjust the search range if reviewing an older run.

```spl
index=_internal sourcetype=scheduler earliest=-15m latest=now
savedsearch_name="SOC - SSH Brute Force Detection"
| sort 0 scheduled_time
| eval scheduled_time=strftime(scheduled_time,"%Y-%m-%d %H:%M:%S %Z")
| table scheduled_time status result_count fired suppressed
```

[Replay ingestion](screenshots/28_alert_test_ingestion_validation.png) · [Triggered result](screenshots/30_triggered_alert_investigation.png) · [All SPL searches](detections/)

## Scope and limitations

The [validation report](validation/detection_validation.md) covers 15 test cases across several query versions. Earlier correlation tests used a single-burst test harness. The revised query was checked against the original case, two separated bursts and the time boundaries. A full rerun of the earlier suite against the revised query remains open.

The test verified suppression one minute after the first alert. Suppression expiry, late arrivals, overlapping bursts and production-scale performance remain unverified. Slow or distributed guessing may stay below the per-group threshold. A live investigation would need account-owner confirmation and host or session evidence.
