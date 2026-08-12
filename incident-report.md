# Investigation Report: Encoded PowerShell Execution

## Summary

Splunk detected PowerShell launched with the `-EncodedCommand` parameter on the Windows lab endpoint. The activity was generated as an authorized benign simulation to validate Sysmon collection, Splunk ingestion, detection logic, alerting, and dashboard visibility.

## Detection details

| Field | Observation |
| --- | --- |
| Data source | Microsoft-Windows-Sysmon/Operational |
| Event ID | 1 — Process creation |
| Process | powershell.exe |
| Indicator | `-EncodedCommand` present in the command line |
| Number of events | 2 |
| Activity type | Authorized lab simulation |

## Analysis

The events contained the expected PowerShell executable, user context, parent process, command line, and process hashes. The encoded value resolved to a harmless command that printed a lab test message. No evidence of a malicious payload, persistence, lateral movement, or command-and-control activity was observed.

## MITRE ATT&CK mapping

- **T1059.001 — PowerShell** under the Execution tactic
- **T1027.010 — Command Obfuscation** as supporting behavior because Base64 encoding obscured the command text

## Disposition

**Benign true positive.** The detection correctly identified the targeted behavior, but the activity was authorized and required no containment.

## Recommendations

- Retain the detection as a scheduled alert.
- Investigate future matches using user, parent process, command line, hashes, and related endpoint activity.
- Tune known administrative scripts only after confirming their expected source and behavior.

