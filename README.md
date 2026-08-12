# Sysmon PowerShell Threat Monitoring

## Project overview

This project demonstrates endpoint threat detection using Microsoft Sysmon and Splunk Cloud. Windows process telemetry was collected with Sysmon, forwarded to Splunk through the Universal Forwarder, and analyzed with SPL to detect PowerShell launched with the `-EncodedCommand` parameter.

The lab includes a scheduled alert, an investigation table, and a dashboard that displays encoded PowerShell activity over time.

## Objectives

- Configure Sysmon to collect detailed Windows endpoint activity
- Forward the Sysmon Operational log to Splunk Cloud
- Detect encoded PowerShell execution in Sysmon Event ID 1
- Extract useful investigation fields from raw XML events
- Create a scheduled alert for future detections
- Build an analyst dashboard for monitoring and investigation
- Map the observed behavior to MITRE ATT&CK

## Architecture

```text
Windows endpoint -> Sysmon -> Windows Event Log -> Splunk Universal Forwarder -> Splunk Cloud
```

## Tools and technologies

- Microsoft Sysmon
- Windows PowerShell
- Splunk Universal Forwarder
- Splunk Cloud
- Search Processing Language (SPL)
- MITRE ATT&CK

## Detection logic

The detection searches Sysmon process creation events for the `EncodedCommand` PowerShell parameter. The full SPL is available in [`detections/encoded-powershell.spl`](detections/encoded-powershell.spl).

Important investigation fields include:

- Event time and endpoint
- User account
- Process and parent process
- Full command line
- Process hashes

## Dashboard

The dashboard provides:

- Total encoded PowerShell detections
- Detections over time
- Detailed process information for investigation

![Sysmon PowerShell Threat Monitoring dashboard](screenshots/sysmon-powershell-dashboard.png)

## Detection result

The benign simulation generated a Sysmon Event ID 1 showing `powershell.exe` launched with `-EncodedCommand`. Splunk identified the event and extracted the user, parent process, process image, command line, and hashes.

![Encoded PowerShell detection results](screenshots/encoded-powershell-detection.png)

## Alert configuration

- **Alert name:** Encoded PowerShell Execution Detected
- **Schedule:** Every hour
- **Search window:** Previous 60 minutes
- **Trigger:** Number of results greater than zero
- **Trigger mode:** Once per search

## MITRE ATT&CK mapping

- **T1059.001 — PowerShell:** PowerShell can be abused to execute commands and scripts on Windows systems.
- **T1027.010 — Command Obfuscation:** Base64 encoding can make command content harder to recognize and analyze.

The simulated command was harmless. The detection focuses on behavior that may require investigation rather than treating every encoded command as confirmed malicious activity.

## Findings

Two authorized encoded PowerShell test events were detected during the lab. Both originated from the expected lab endpoint and user account. No malicious payload, persistence, or network activity was observed.

## Skills demonstrated

- Endpoint telemetry collection and validation
- Windows process analysis
- Splunk data ingestion and SPL searches
- XML field extraction with `rex`
- Alert creation and dashboard development
- MITRE ATT&CK mapping
- Security investigation documentation

## Repository structure

```text
.
├── README.md
├── alert-configuration.md
├── incident-report.md
├── config/
│   └── inputs.conf
├── detections/
│   ├── dashboard-searches.spl
│   └── encoded-powershell.spl
└── screenshots/
    ├── encoded-powershell-detection.png
    └── sysmon-powershell-dashboard.png
```

## References

- [MITRE ATT&CK T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE ATT&CK T1027.010 — Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/)

