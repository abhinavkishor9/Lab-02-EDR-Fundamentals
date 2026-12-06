
# Investigation Notes – Lab 02: EDR Fundamentals

## 1. Investigation Overview

This investigation focused on validating endpoint telemetry collection using Sysmon 15.21 on a Windows 11 endpoint.

The objective was to generate controlled endpoint activity, retrieve the corresponding Sysmon records, and understand how configuration rules influence event visibility.

The investigation covered:

- Process creation
- File creation
- Network connections
- DNS queries
- Event correlation
- Telemetry coverage and filtering

Sysmon was used as the endpoint telemetry source. No commercial EDR platform was deployed or tested.

## 2. Environment Details

| Attribute | Value |
|---|---|
| Operating system | Windows 11 |
| PowerShell | 7.7.0 |
| Sysmon version | 15.21 |
| Sysmon service | Sysmon64 |
| Sysmon configuration | `C:\Tools\Sysmon\sysmonconfig.xml` |
| Event channel | `Microsoft-Windows-Sysmon/Operational` |
| Lab directory | `C:\EPP-EDR-Labs\Lab02` |

## 3. Initial Endpoint Validation

### Sysmon service

Command:

```powershell
Get-Service Sysmon64
```

Observed result:

- Service name: Sysmon64
- Status: Running

### Active configuration

Command:

```powershell
& "C:\Tools\Sysmon\Sysmon64.exe" -c
```

Observed configuration details:

- Sysmon version: 15.21
- Configuration file: `C:\Tools\Sysmon\sysmonconfig.xml`
- Network connection monitoring: Enabled
- DNS lookup: Enabled
- Image loading: Disabled
- Hashing algorithms: MD5, SHA256, IMPHASH

The configuration was inspected without replacing or modifying it.

## 4. Controlled Process Activity

A Notepad process was launched:

```powershell
$StartTime = Get-Date

Start-Process notepad.exe

Start-Sleep -Seconds 5

Get-Process notepad
```

Observed result:

- Process name: notepad
- Process ID: 10728

This confirmed that the Notepad process was running.

However, the displayed Event ID 1 query result did not establish a matching process creation event for this Notepad instance.

### Event ID 1 observation

The query returned a process creation record for:

- Image: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- Command line: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\WMIPermanentEventLab\Payload\wmi-payload.ps1"`
- User: `NT AUTHORITY\SYSTEM`
- Integrity level: System

This was a separate observed process event. The available output does not establish that it was created by the Notepad test.

**Investigation note:** Do not associate an event with a test activity merely because it appears in a nearby time window. Validate the image, command line, process identifiers, and parent process context.

## 5. Initial File Creation Test

A harmless text file was created:

```powershell
$TestFile = "$LabPath\evidence\edr-test.txt"

"EDR telemetry learning exercise" |
    Out-File -FilePath $TestFile
```

File verification:

```powershell
Get-Item $TestFile |
    Select-Object FullName, Length, CreationTime, LastWriteTime
```

Observed result:

- File: `edr-test.txt`
- Size: 33 bytes
- Creation time: 06-12-2026 10:51:06
- Last write time: 06-12-2026 10:51:06

A targeted Event ID 11 query for this filename returned no matching event.

The file existed, but the expected telemetry record was not present.

## 6. Sysmon Configuration Review

The active configuration was inspected using:

```powershell
& "C:\Tools\Sysmon\Sysmon64.exe" -c
```

The Event ID 11 section was:

`FileCreate onmatch: include`

The inclusion rules contained selected extensions and directory paths, including `.ps1`, `.exe`, `.dll`, `.bat`, `.cmd`, and selected Windows and user directories.

The following were not included by the displayed rules:

- `.txt` extension
- `C:\EPP-EDR-Labs\Lab02\evidence\`

This explained why the `.txt` test file did not match the active FileCreate inclusion rules.

The absence of the event was therefore consistent with the observed configuration.

## 7. Controlled FileCreate Rule Validation

A second harmless test file was created with a `.ps1` extension:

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

Observed result:

- Event ID: 11
- TargetFilename: `C:\EPP-EDR-Labs\Lab02\evidence\edr-test-include-rule.ps1`
- Image: PowerShell 7.7.0 (`pwsh.exe`)
- User: `DESKTOP-9MMM37V\Dell`
- ProcessId: 24052

This confirmed that Event ID 11 was operational for a file matching the configured inclusion rules.

No Sysmon configuration changes were required for this validation.

## 8. DNS Query Investigation

A controlled DNS lookup was performed:

```powershell
Resolve-DnsName example.com
```

The lookup returned A and AAAA records.

The corresponding Sysmon query used:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = 22
    StartTime = $StartTime.AddMinutes(-1)
} -MaxEvents 20 -ErrorAction SilentlyContinue |
Select-Object TimeCreated, Id, Message |
Format-List
```

Observed Event ID 22 details:

- QueryName: `example.com`
- QueryStatus: `0`
- Image: PowerShell 7.7.0 (`pwsh.exe`)
- ProcessId: 24052
- User: `DESKTOP-9MMM37V\Dell`

The Event ID 22 record shared the same ProcessGuid and ProcessId as the Event ID 11 record for `edr-test-include-rule.ps1`.

This provided a useful example of correlating two different event types to the same process.

## 9. Network Connection Observation

A Sysmon Event ID 3 record was observed for:

- Image: Zoho Mail Desktop
- Protocol: TCP
- Initiated: True
- Source IP: `192.168.1.11`
- Destination IP: `169.148.149.132`
- Destination port: `443`
- Destination hostname: Not available in the displayed event

This was an observed connection from a desktop application.

The record alone does not establish whether the connection was benign or malicious. Additional context, such as application legitimacy, destination reputation, network records, and user activity, would be needed for a security assessment.

It was not established as part of the controlled DNS test.

## 10. Event Correlation

| Event ID | Event | Relevant observation |
|---|---|---|
| 1 | Process Create | PowerShell 5.1 executed a WMI lab payload as SYSTEM |
| 3 | Network Connect | Zoho Mail Desktop initiated a TCP connection to port 443 |
| 11 | File Create | PowerShell created the `.ps1` test file |
| 22 | DNS Query | PowerShell queried `example.com` |

### Correlation result

The Event ID 11 and Event ID 22 records for the `.ps1` test and `example.com` query shared:

- ProcessGuid: `{6a3a75f0-efbf-6b14-2304-020000003000}`
- ProcessId: `24052`
- Image: PowerShell 7.7.0
- User: `DESKTOP-9MMM37V\Dell`

This supports the conclusion that both records relate to the same PowerShell process.

The Event ID 1 WMI payload record and Event ID 3 Zoho Mail connection should be treated as separate observations unless further evidence establishes a relationship.

## 11. Evidence Files

The following files were present in the Lab02 evidence directory:

| File | Purpose |
|---|---|
| `activity-window.txt` | Records the activity start and end times |
| `process-events.txt` | Saved process event query output |
| `file-events.txt` | Saved file event query output |
| `edr-test.txt` | Initial harmless text file |
| `edr-test-include-rule.ps1` | File used to validate the FileCreate inclusion rule |

A separate file containing the successful Event ID 11 validation output should be retained for easy review.

## 12. Findings

### Confirmed

1. Sysmon64 service was running.
2. The active Sysmon configuration was successfully inspected.
3. A Notepad process was launched and verified through `Get-Process`.
4. The `.txt` test file was created successfully.
5. No matching Event ID 11 was returned for the `.txt` file.
6. The active FileCreate inclusion rules did not cover that `.txt` file and path.
7. The `.ps1` test file generated Event ID 11.
8. A DNS query for `example.com` generated Event ID 22.
9. Event ID 11 and Event ID 22 for the test PowerShell process shared the same ProcessGuid and ProcessId.
10. An Event ID 3 network connection record was observed.

### Not established

- That the Notepad process generated the displayed Event ID 1 record.
- That the observed WMI payload execution was malicious.
- That the Zoho Mail Desktop network connection was malicious.
- That the endpoint generated an EDR alert.
- That any threat was detected, contained, or remediated.

## 13. Investigation Conclusion

The exercise demonstrated how endpoint telemetry can be collected and correlated using Sysmon.

The missing Event ID 11 record for the `.txt` file was explained by the active configuration's inclusion rules. The successful `.ps1` test demonstrated that the event collection mechanism was functioning for files matching those rules.

The DNS and file creation records also demonstrated the value of ProcessGuid-based correlation.

The central investigative lesson is that telemetry must be interpreted in the context of sensor configuration and event coverage. An absent event is not proof that an activity did not occur.
