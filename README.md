# SOC Detection Engineering Labs

**Security Monitoring | Threat Detection | Incident Investigation | SIEM**

A collection of hands-on cybersecurity projects focused on
developing practical Security Operations Center (SOC) skills
through controlled simulations, detection engineering,
security monitoring and incident investigation.

## Author

**Abhijith Saji**

- B.Sc. Electronics and Communication
- Certified SOC Analyst (CSA)
- Career focus: SOC Analysis and Detection Engineering
- GitHub: [AJ511-ops](https://github.com/AJ511-ops)

## Completed Projects

| ID | Project | Technologies | Status |
|---|---|---|---|
| 01 | [SSH Brute-Force Detection and Investigation](01-ssh-splunk/) | Splunk Enterprise, SPL, Python, Linux | Completed |

## Project 01 — SSH Brute-Force Detection

Developed a Splunk-based detection lab to identify repeated
SSH authentication failures and correlate subsequent
successful logins using synthetic security events.

### Key Features

- Rolling five-minute brute-force detection
- Successful login correlation
- Duplicate event handling
- Automated scheduled alerting
- Field-based alert suppression
- Interactive nine-panel security dashboard
- Synthetic authentication event generation
- Detection regression testing
- Incident investigation reporting

### Project Deliverables

| Deliverable | Quantity |
|---|---:|
| SPL searches | 10 |
| Dashboard panels | 9 |
| Documented test cases | 15 |
| Evidence screenshots | 33 |
| Synthetic datasets | 2 |
| Scheduled alert rules | 1 |

### Dashboard Preview

![SSH Authentication Security Dashboard](01-ssh-splunk/screenshots/21_complete_ssh_dashboard.png)

### Explore the Project

- [Project overview](01-ssh-splunk/README.md)
- [Detection queries](01-ssh-splunk/detections/)
- [Dashboard configuration](01-ssh-splunk/dashboards/)
- [Incident investigation report](01-ssh-splunk/reports/ssh_incident_investigation.md)
- [Detection validation report](01-ssh-splunk/validation/detection_validation.md)
- [Alert configuration](01-ssh-splunk/detections/alert_configuration.md)
- [Python scripts](01-ssh-splunk/scripts/)
- [Supporting evidence](01-ssh-splunk/screenshots/)

## Technical Skills Demonstrated

| Category | Skills |
|---|---|
| SIEM | Splunk Enterprise, SPL |
| Detection Engineering | Threshold detection, rolling windows |
| Log Analysis | Authentication logs, event correlation |
| Alert Management | Scheduled searches, alert throttling |
| Automation | Python, synthetic event generation |
| Investigation | Timeline analysis, evidence review |
| Quality Assurance | Regression testing, boundary testing |
| Documentation | Incident reporting, technical documentation |

## Laboratory Methodology

Each project follows a structured workflow.

1. Define the security detection objective.
2. Prepare a controlled laboratory environment.
3. Generate or collect authorized security events.
4. Develop detection and correlation logic.
5. Validate expected and unexpected scenarios.
6. Investigate findings and document limitations.
7. Preserve reproducible evidence.

## Ethical and Security Statement

All published exercises are intended for defensive
cybersecurity education and authorized laboratory use.

Project 01 uses synthetic authentication events.
No real credentials or production authentication logs
are required to reproduce the exercise.

The detection rules require environment-specific
validation before production deployment.

---

Maintained by [Abhijith Saji](https://github.com/AJ511-ops)
