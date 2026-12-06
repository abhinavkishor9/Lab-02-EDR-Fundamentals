
# Troubleshooting Notes – Lab 02: EDR Fundamentals

## 1. Overview

This document records the issues encountered during the EDR Fundamentals lab, the validation steps performed, and the conclusions reached.

The main troubleshooting issue was the absence of a Sysmon Event ID 11 record for a `.txt` file that had been created successfully.

## 2. Issue: Sysmon Event ID 11 Not Found for the Test File

### Symptom

The following file was created:

`C:\EPP-EDR-Labs\Lab02\evidence\edr-test.txt`

File verification showed:

- File existed.
- Size: 33 bytes.
- Creation time: 06-12-2026 10:51:06.
- Last write time: 06-12-2026 10:51:06.

However, a targeted Sysmon Event ID 11 query for `edr-test.txt` returned no matching record.

### Step 1: Verify the file

```powershell
Get-Item "C:\EPP-EDR-Labs\Lab02\evidence\edr-test.txt" |
Select-Object FullName, Length, CreationTime, LastWriteTime
```

This confirmed that the file creation operation had completed.

### Step 2: Query Event ID 11

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = 11
    StartTime = (Get-Date "2026-12-06 10:49:00")
    EndTime = (Get-Date "2026-12-06 10:54:00")
} -ErrorAction SilentlyContinue |
Where-Object {
    $_.Message -like "*edr-test.txt*"
} |
Select-Object TimeCreated, Id, Message |
Format-List
```

No matching record was returned.

### Step 3: Verify Sysmon service health

```powershell
Get-Service Sysmon64
```

Observed result:

`Running`

This showed that the Sysmon service was running. It did not, by itself, prove that every type of event was configured for collection.

### Step 4: Inspect the active configuration

```powershell
& "C:\Tools\Sysmon\Sysmon64.exe" -c
```

The active configuration was:

`C:\Tools\Sysmon\sysmonconfig.xml`

The Event ID 11 section used:

`FileCreate onmatch: include`

The displayed inclusion rules covered selected file extensions and paths. The `.ps1` extension was included, but `.txt` was not. The Lab02 evidence directory was also not listed as an included path.

### Root Cause

The `.txt` file did not match the active FileCreate inclusion rules.

The evidence supported a configuration-filtering explanation rather than a Sysmon service failure.

## 3. Validation: Test a File Extension Covered by the Rules

Instead of changing the active Sysmon configuration, a harmless `.ps1` file was created.

```powershell
$LabPath = "C:\EPP-EDR-Labs\Lab02"
$TestFile = "$LabPath\evidence\edr-test-include-rule.ps1"

$StartTime = Get-Date

"# Harmless Sysmon file creation test" |
Set-Content -Path $TestFile

Start-Sleep -Seconds 2

$EndTime = Get-Date

$Events = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = 11
    StartTime = $StartTime.AddSeconds(-5)
    EndTime = $EndTime.AddSeconds(10)
} -ErrorAction SilentlyContinue

$Events |
Where-Object {
    $_.Message -like "*edr-test-include-rule.ps1*"
} |
Select-Object TimeCreated, Id, Message |
Format-List
```

### Observed Result

Event ID 11 was returned.

The event contained:

- TargetFilename: `C:\EPP-EDR-Labs\Lab02\evidence\edr-test-include-rule.ps1`
- Image: PowerShell 7.7.0 (`pwsh.exe`)
- ProcessId: 24052
- User: `DESKTOP-9MMM37V\Dell`

### Conclusion

The successful `.ps1` test confirmed that Event ID 11 was being collected when the file matched an inclusion rule.

The original `.txt` file was not retroactively captured.

## 4. Important Configuration Lesson

Sysmon event collection depends on the active configuration.

A service can be running while particular event types or file paths are excluded from collection.

For this reason, an investigation should verify:

1. Whether the Sysmon service is running.
2. Whether the relevant event type is configured.
3. Whether inclusion and exclusion rules cover the activity being investigated.
4. Whether the query uses the correct event channel, event ID, and time window.
5. Whether the expected event was actually generated and retained.

## 5. Why the Active Configuration Was Not Changed

The existing Sysmon configuration was inspected but not modified during this exercise.

This avoided changing the endpoint's existing telemetry coverage simply to make one test file appear in the log.

If broader `.txt` file monitoring is required in a future lab, use a separate lab-specific configuration or make a controlled, backed-up configuration change after reviewing the impact.

Do not replace an existing Sysmon configuration without preserving the original configuration and understanding the effect on event volume and filtering.

## 6. Additional Investigation Observations

### Event ID 1

A process creation event was returned for PowerShell 5.1 executing:

`C:\WMIPermanentEventLab\Payload\wmi-payload.ps1`

The process was running as `NT AUTHORITY\SYSTEM`.

This was not established as the Notepad process launched during the controlled test.

### Event ID 3

A network connection record was observed for Zoho Mail Desktop communicating over TCP port 443.

The event alone was insufficient to classify the connection as malicious.

### Event ID 22

A DNS query for `example.com` was recorded for the PowerShell 7.7.0 process that created the `.ps1` test file.

The event shared the same ProcessGuid and ProcessId as the Event ID 11 record.

## 7. Common Troubleshooting Checks

### Check the Sysmon service

```powershell
Get-Service Sysmon64
```

### Check the Sysmon event channel

```powershell
Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational"
```

### Check the active configuration

```powershell
& "C:\Tools\Sysmon\Sysmon64.exe" -c
```

### Query recent Event ID 11 records

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = 11
} -MaxEvents 10 |
Select-Object TimeCreated, Id, Message |
Format-List
```

### Search for a specific file

```powershell
$TargetFile = "edr-test-include-rule.ps1"

Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = 11
    StartTime = (Get-Date).AddMinutes(-15)
} -ErrorAction SilentlyContinue |
Where-Object {
    $_.Message -like "*$TargetFile*"
} |
Select-Object TimeCreated, Id, Message |
Format-List
```

### Verify a test file exists

```powershell
Get-Item "C:\EPP-EDR-Labs\Lab02\evidence\edr-test-include-rule.ps1" |
Select-Object FullName, Length, CreationTime, LastWriteTime
```

## 8. Troubleshooting Summary

| Issue | Investigation | Outcome |
|---|---|---|
| Event ID 11 missing for `.txt` | Checked file, service, and active configuration | Inclusion rules did not cover the test file |
| Need to validate Event ID 11 | Created a harmless `.ps1` file | Matching Event ID 11 was recorded |
| Need to inspect process activity | Queried Event ID 1 | A PowerShell WMI payload execution event was observed; it was not linked to the Notepad test |
| Need to inspect DNS activity | Queried Event ID 22 | `example.com` query was recorded |
| Need to inspect network activity | Queried Event ID 3 | Zoho Mail Desktop connection to port 443 was observed |

## 9. Key Lessons

- A missing event is not automatically evidence of a failed sensor.
- Event filtering can explain gaps in telemetry.
- Verify the active configuration before changing it.
- Test with activity that matches the configured rules.
- Preserve the original configuration before making changes.
- Use ProcessGuid, ProcessId, timestamps, and image paths for correlation.
- Do not label ordinary endpoint activity as malicious without supporting evidence.
