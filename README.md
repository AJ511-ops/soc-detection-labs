# SOC Detection Engineering Labs

A cybersecurity portfolio focused on security monitoring, threat detection,
log analysis and incident investigation through controlled laboratory
simulations.

Each project documents its detection methodology, implementation,
validation results and supporting evidence.

## Projects

| Project | Objective | Technologies |
|---|---|---|
| [SSH Brute-Force Detection and Investigation](ssh-brute-force-detection-splunk/README.md) | Detect repeated SSH authentication failures, correlate successful logins and investigate scheduled alerts. | Splunk Enterprise, SPL, Python, Linux |
| [Python SSH Log Detector](python-ssh-log-detector/README.md) | Build a command-line authentication log detector and validate rolling-window detection against Splunk. | Python, CSV, JSON, unittest |
| [Port Scan Detection Using Zeek](port-scan-detection-zeek/README.md) | Identify vertical and horizontal scans in synthetic connection logs and investigate benign explanations. | Zeek, Python, Linux |

## Technical Skills

| Category | Skills |
|---|---|
| Security monitoring | SIEM, Splunk Enterprise, SPL |
| Detection engineering | Threshold detection, rolling windows, event correlation |
| Log analysis | Authentication events, timestamp normalization, deduplication |
| Alert management | Scheduled searches, alert throttling |
| Security automation | Python, command-line applications, structured reporting |
| Incident investigation | Timeline reconstruction, evidence analysis, incident reporting |
| Detection validation | Regression testing, boundary testing, cross-platform comparison |

## Lab Methodology

- Define the security objective and expected detection behavior.
- Prepare authorized datasets and controlled test scenarios.
- Implement detection and correlation logic.
- Validate positive, negative and boundary conditions.
- Investigate findings and document limitations.
- Preserve reproducible evidence and test results.

## About

**Abhijith Saji**

- B.Sc. Electronics and Communication
- Certified SOC Analyst (CSA)
- Career focus — SOC Analysis and Detection Engineering
- GitHub — [AJ511-ops](https://github.com/AJ511-ops)

## Responsible Use

These projects are designed for defensive cybersecurity education
and authorized laboratory environments. The SSH exercises use synthetic
authentication events.

Detection rules require environment-specific validation before
production deployment.
