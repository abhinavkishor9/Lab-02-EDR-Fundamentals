# Lab 02 – EDR Fundamentals
## Overview

This lab introduces Endpoint Detection and Response (EDR) concepts through practical endpoint telemetry collection and investigation using Sysmon on Windows 11.

The exercise focuses on understanding how endpoint activity is recorded, how telemetry can be queried, and how an analyst can correlate process, file, network, and DNS events during an investigation.

Sysmon is used as a telemetry source. It is not a standalone EDR platform and does not independently provide the complete detection, investigation, containment, and remediation workflow associated with an EDR solution.

## Objectives

- Understand the purpose and operating principles of EDR.
- Identify the difference between endpoint protection and endpoint detection and response.
- Verify Sysmon service health and inspect its active configuration.
- Generate controlled endpoint activity.
- Query Sysmon events using PowerShell.
- Examine process creation, file creation, network connection, and DNS telemetry.
- Understand how Sysmon configuration rules affect event visibility.
- Correlate events using ProcessGuid, ProcessId, timestamps, and process image.
- Document findings without treating every observed event as malicious.

## Environment

| Component | Details |
|---|---|
| Operating system | Windows 11 |
| Shell | PowerShell 7.7.0 |
| Telemetry source | Sysmon 15.21 |
| Sysmon service | Sysmon64 |
| Sysmon executable | `C:\Tools\Sysmon\Sysmon64.exe` |
| Active configuration | `C:\Tools\Sysmon\sysmonconfig.xml` |
| Event log | `Microsoft-Windows-Sysmon/Operational` |
| Lab directory | `C:\EPP-EDR-Labs\Lab02` |

## Activities Performed

1. Created the Lab02 directory structure.
2. Verified that the Sysmon64 service was running.
3. Inspected the active Sysmon configuration.
4. Launched Notepad as a controlled process activity test.
5. Created a harmless `.txt` evidence file.
6. Queried Sysmon Event ID 1 and Event ID 11.
7. Investigated why the `.txt` file did not generate a matching Event ID 11.
8. Reviewed the FileCreate inclusion rules.
9. Created a harmless `.ps1` file to validate the inclusion rules.
10. Confirmed that the `.ps1` file generated Event ID 11.
11. Generated a DNS lookup for `example.com` and examined Event ID 22.
12. Examined an Event ID 3 network connection record.
13. Saved selected telemetry and activity-window evidence.

## Key Findings

### 1. Sysmon service and configuration

The Sysmon64 service was running, and the active configuration was:

`C:\Tools\Sysmon\sysmonconfig.xml`

The configuration showed that network connection and DNS telemetry were enabled. Image loading was disabled.

### 2. Process creation telemetry

A Sysmon Event ID 1 record was observed for a Windows PowerShell 5.1 process executing:

`C:\WMIPermanentEventLab\Payload\wmi-payload.ps1`

The process was running as `NT AUTHORITY\SYSTEM`.

This was an observed process event in the queried time window. It was not established as part of the controlled Notepad test.

### 3. File creation filtering

The initial `.txt` file was created successfully:

`C:\EPP-EDR-Labs\Lab02\evidence\edr-test.txt`

However, no matching Event ID 11 was returned.

Inspection of the active configuration showed that the FileCreate inclusion rules covered selected file extensions and paths. The `.txt` extension and the Lab02 evidence directory were not included in those rules.

A subsequent `.ps1` test file matched an inclusion rule and generated Event ID 11.

### 4. DNS telemetry

A DNS lookup for `example.com` was performed using:

`Resolve-DnsName example.com`

Sysmon Event ID 22 recorded the query. The event showed `QueryStatus: 0`, indicating that the query completed successfully.

The DNS event shared its ProcessGuid and ProcessId with the Event ID 11 record for the `.ps1` test file.

### 5. Network connection telemetry

A Sysmon Event ID 3 record showed a TCP connection initiated by Zoho Mail Desktop to destination port 443.

This was observed background endpoint telemetry. The record alone does not establish suspicious or malicious activity.

## Evidence Collected

The following files were present in the Lab02 evidence directory at the end of the exercise:

- `activity-window.txt`
- `process-events.txt`
- `file-events.txt`
- `edr-test.txt`
- `edr-test-include-rule.ps1`

The successful Event ID 11 validation output should also be retained as a separate evidence file.

## Lessons Learned

- EDR investigations depend on reliable and sufficiently broad endpoint telemetry.
- Sysmon records events according to its active configuration.
- An event not appearing in the log does not automatically mean the activity did not occur.
- File creation and file modification are different activities and should not be confused.
- ProcessGuid is useful for correlating events associated with the same process.
- ProcessId alone is not a reliable long-term correlation identifier because process IDs can be reused.
- A DNS query or network connection is not inherently malicious.
- An observed event must be interpreted using its process context, user context, timestamp, and surrounding activity.
- Sysmon provides telemetry, not the complete capabilities of an EDR platform.

## Conclusion

This lab demonstrated the fundamentals of endpoint telemetry collection and investigation using Sysmon.

The most important finding was the missing Event ID 11 record for the `.txt` test file. By inspecting the active configuration and testing a file extension that matched an inclusion rule, the filtering behaviour was established.

The exercise also demonstrated how process identifiers and event metadata can help correlate file and DNS activity during an endpoint investigation.

**Status:** Completed – EDR fundamentals and Sysmon telemetry validation.
