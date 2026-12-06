
# Timeline – Lab 02: EDR Fundamentals

## Overview

This timeline records the main activities performed during the EDR Fundamentals lab on 06 December 2026.

All times below are local endpoint times as displayed in PowerShell and the Windows event viewer output.

| Time | Activity | Observation |
|---|---|---|
| 10:46 | Lab directory creation | Created `C:\EPP-EDR-Labs\Lab02` with evidence, logs, analysis, and reports directories |
| 10:46 | Sysmon service validation | `Sysmon64` service reported as Running |
| 10:46 onward | Sysmon configuration inspection | Confirmed active configuration path and reviewed event collection settings |
| 10:50:50 | Controlled activity window started | Recorded the beginning of the Notepad and file creation test |
| 10:50 onward | Notepad launched | Notepad process was verified with ProcessId 10728 |
| 10:51:06 | Text file created | `edr-test.txt` was created successfully; size was 33 bytes |
| 10:51:35 | Controlled activity window ended | Recorded the end of the initial test window |
| 10:52:22 | Sysmon Event ID 1 observed | PowerShell 5.1 process creation event for `C:\WMIPermanentEventLab\Payload\wmi-payload.ps1`, running as SYSTEM |
| 10:58:54 | Sysmon Event ID 11 observed | Creation of `edr-test-include-rule.ps1` was recorded |
| 10:59:45 | Sysmon Event ID 3 observed | Zoho Mail Desktop initiated a TCP connection to destination port 443 |
| 10:59:52 | Sysmon Event ID 22 observed | PowerShell recorded a DNS query for `example.com` |
| 11:01 | Process event evidence saved | `process-events.txt` was saved |
| 11:02 | File event and activity-window evidence saved | `file-events.txt` and `activity-window.txt` were saved |

## Investigation Notes

### 10:50–10:51: Initial controlled activity

Notepad was launched and verified as a running process.

A harmless `.txt` file was created in the Lab02 evidence directory. The file existed, but a targeted Event ID 11 query returned no matching event.

### 10:52: Process creation observation

An Event ID 1 record was returned for a PowerShell 5.1 process executing a WMI lab payload as SYSTEM.

The available evidence did not establish a relationship between this process and the Notepad test.

### 10:58: FileCreate validation

A harmless `.ps1` file was created in the same evidence directory.

Sysmon recorded Event ID 11 for the file. This matched the `.ps1` inclusion rule found in the active configuration.

### 10:59: DNS and network telemetry

The DNS query for `example.com` was recorded as Event ID 22.

The Event ID 22 record and the Event ID 11 record for the `.ps1` file shared the same ProcessGuid and ProcessId.

A separate Event ID 3 record showed a network connection initiated by Zoho Mail Desktop. No relationship between that connection and the controlled DNS test was established.

## Final State

The following evidence files were present in the Lab02 evidence directory:

- `activity-window.txt`
- `process-events.txt`
- `file-events.txt`
- `edr-test.txt`
- `edr-test-include-rule.ps1`

The lab established that Sysmon Event ID 11 was working for files matching the active inclusion rules.

The missing `.txt` event was explained by the configuration's filtering behaviour. No active Sysmon configuration changes were made.
