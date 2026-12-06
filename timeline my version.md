# Timeline 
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

