# Lab-02-EDR-Fundamentals
## Overview
### 1. What is Endpoint Detection and Response?

Endpoint Detection and Response (EDR) is a security approach that continuously monitors endpoint activity, collects security telemetry, identifies potentially suspicious behaviour, and supports investigation and response.

An endpoint can be:

- Desktop or laptop
- Server
- Virtual machine
- Workstation
- Other computing device connected to an organization's environment

Traditional endpoint protection primarily focuses on preventing threats. EDR extends endpoint security by providing visibility into what happens on a device and helping security teams investigate suspicious activity.

### 2. How EDR Works

An EDR workflow can be understood through five major stages:

1. **Telemetry collection:** Gather endpoint activity such as process creation, file operations, registry changes, network connections, and user activity.
2. **Detection:** Apply rules, analytics, behavioural monitoring, and threat intelligence to identify suspicious patterns.
3. **Investigation:** Examine alerts and related endpoint events to understand what happened.
4. **Response:** Take appropriate action, such as terminating a process, quarantining a file, or isolating an endpoint, when supported by the platform and justified by the investigation.
5. **Recovery and review:** Restore normal operations, verify the outcome, and document lessons learned.

The objective is not simply to collect logs. It is to turn endpoint activity into useful security context and actionable investigation results.

### 3. What is Endpoint Telemetry?

Endpoint telemetry is the activity data collected from an endpoint.

Common telemetry categories include:

| Telemetry | What it records | Investigation value |
|---|---|---|
| Process creation | New processes, command lines, parent processes | Identify unusual execution and process relationships |
| File activity | File creation, deletion, modification, and metadata | Investigate suspicious files and dropped payloads |
| Registry activity | Registry key and value changes | Identify configuration changes and persistence-related activity |
| Network activity | Connections, ports, addresses, and processes | Understand endpoint communication |
| DNS activity | Domain name queries | Identify domains contacted by endpoint processes |
| Authentication activity | Logons, logoffs, and authentication outcomes | Investigate account and access activity |

The availability of each telemetry type depends on the endpoint sensor, its configuration, operating system support, and collection policy.

### 4. Understanding Process Creation

A process is a running instance of an executable.

When an application starts, operating system telemetry may record details such as:

- Process image path
- Process ID
- ProcessGuid
- Command line
- User account
- Parent image
- Parent process information
- File hashes
- Integrity level

For example:

```text
explorer.exe
    └── powershell.exe
          └── notepad.exe
```

This is an illustrative process tree, not an observed result from this lab.

Process relationships can help analysts understand how an application was launched and whether its execution context is expected.

A process name alone is not enough to determine whether an activity is malicious. The full path, command line, parent process, user, hash, signature, and surrounding activity should be considered.

### 5. Understanding Sysmon

Sysmon is a Windows system service and driver that records detailed system activity to the Windows Event Log.

It is commonly used for:

- Endpoint telemetry collection
- Threat hunting
- Digital forensics
- Detection engineering
- Security monitoring

Sysmon is not a complete EDR platform.

It does not independently provide the full alert investigation, endpoint isolation, case management, and remediation capabilities associated with an EDR product.

Its usefulness depends heavily on the active configuration.

### 6. Important Sysmon Event IDs

| Event ID | Event | Description |
|---|---|---|
| 1 | Process Create | Records process creation |
| 2 | File creation time changed | Records changes to file creation timestamps |
| 3 | Network Connection | Records network connections |
| 5 | Process Terminated | Records process termination |
| 7 | Image Loaded | Records module or image loading |
| 11 | File Create | Records file creation or overwrite activity |
| 12 | Registry object create/delete | Records registry key and object activity |
| 13 | Registry value set | Records registry value modifications |
| 22 | DNS Query | Records DNS queries |

Not every event is necessarily enabled or collected by a given Sysmon configuration.

### 7. Understanding Sysmon Configuration and Filtering

Sysmon configuration rules determine which events are collected and which are excluded.

For example, a FileCreate rule may include selected file extensions:

```xml
<TargetFilename condition="end with">.ps1</TargetFilename>
```

A configuration may collect `.ps1` file creation events without collecting every `.txt` file creation event.

This is important because a missing event does not automatically mean that an activity did not happen.

During an investigation, analysts should verify:

- Whether the event type is enabled.
- Whether the relevant path or extension is included.
- Whether exclusion rules apply.
- Whether the query covers the correct time range.
- Whether the event is available in the expected log channel.

Filtering helps control event volume, but restrictive filtering can also create visibility gaps.

### 8. Event Correlation

An endpoint investigation rarely depends on a single event.

Analysts correlate multiple records using fields such as:

- ProcessGuid
- ProcessId
- ParentProcessGuid
- ParentProcessId
- Timestamp
- Image path
- User
- File path
- Destination IP and port
- DNS query name

#### ProcessGuid

ProcessGuid is a useful identifier for correlating Sysmon events associated with the same process.

#### ProcessId

ProcessId identifies a process while it is running. However, process IDs can be reused after a process exits, so ProcessId should not be used as the only long-term correlation key.

#### Timestamp

Timestamps help establish the sequence of events. Analysts should account for local time, UTC time, and time-zone offsets when comparing records from different sources.

### 9. EPP vs EDR

Endpoint Protection Platform (EPP) and Endpoint Detection and Response (EDR) are related but serve different purposes.

| Area | EPP | EDR |
|---|---|---|
| Primary purpose | Prevent endpoint threats | Detect, investigate, and support response |
| Typical focus | Malware prevention and endpoint protection | Endpoint behaviour and incident investigation |
| Visibility | Primarily protection-related status and events | Detailed endpoint activity and telemetry |
| Detection | Known threats and prevention-oriented detections | Behavioural and activity-based detection |
| Response | Block, prevent, or quarantine supported threats | Investigate and perform supported containment or remediation |

Modern endpoint security products may combine EPP and EDR capabilities.

### 10. Investigation Mindset

An analyst should distinguish between:

- **Observed:** Directly supported by telemetry or other evidence.
- **Confirmed:** Validated using sufficient supporting evidence.
- **Plausible:** A reasonable explanation that still requires validation.
- **Unknown:** Information that cannot be established from the available evidence.

For example:

A DNS query for a domain is an observed event. It does not automatically prove that the endpoint communicated with a malicious server or that data was exfiltrated.

Likewise, a PowerShell process is not inherently malicious. Its command line, parent process, user context, script contents, and surrounding activity must be investigated.

### 11. Key Takeaways

- EDR is a workflow for endpoint visibility, detection, investigation, and response.
- Endpoint telemetry is the foundation of an effective investigation.
- Sysmon is a telemetry source, not a complete EDR solution.
- Configuration rules determine which events are visible.
- Event correlation provides more context than isolated records.
- ProcessGuid is useful for connecting events to the same process.
- A missing event is not proof that an activity did not occur.
- Security conclusions must be based on evidence rather than assumptions.

This lab introduces Endpoint Detection and Response (EDR) concepts through practical endpoint telemetry collection and investigation using Sysmon on Windows 11.

The exercise focuses on understanding how endpoint activity is recorded, how telemetry can be queried, and how an analyst can correlate process, file, network, and DNS events during an investigation.

Sysmon is used as a telemetry source. It is not a standalone EDR platform and does not independently provide the complete detection, investigation, containment, and remediation workflow associated with an EDR solution.

## Lab Objectives

### Primary Objective

Understand the fundamentals of Endpoint Detection and Response by generating controlled endpoint activity, examining Sysmon telemetry, and performing basic event correlation on a Windows endpoint.

### Technical Objectives

#### 1. Endpoint Telemetry Collection

- Understand why endpoint telemetry is important to security monitoring.
- Identify common endpoint telemetry categories.
- Understand the role of Sysmon in collecting Windows endpoint activity.
- Verify Sysmon service health and inspect its active configuration.

#### 2. Process Monitoring

- Understand how process creation telemetry supports endpoint investigations.
- Identify process image paths, command lines, ProcessIds, and ProcessGuids.
- Examine the relationship between a process and its execution context.
- Distinguish an observed process event from an event confirmed to be part of a controlled test.

#### 3. File Activity Monitoring

- Understand Sysmon Event ID 11.
- Generate harmless test files.
- Query file creation events using PowerShell.
- Examine how file extensions and directory paths influence event collection.
- Validate the difference between file creation and telemetry visibility.

#### 4. Network and DNS Monitoring

- Understand Sysmon Event IDs 3 and 22.
- Generate a controlled DNS lookup.
- Examine DNS query names, query status, process identifiers, and network connection metadata.
- Recognize that network and DNS events require additional context before security classification.

#### 5. Event Correlation

- Correlate endpoint events using ProcessGuid, ProcessId, timestamps, and process image.
- Understand why ProcessGuid is useful for connecting events from the same process.
- Recognize the limitations of using ProcessId alone.
- Build a basic activity sequence from multiple event records.

#### 6. Configuration and Troubleshooting

- Inspect the active Sysmon configuration.
- Understand inclusion and exclusion rules.
- Investigate why an expected event may be absent.
- Validate event collection using activity that matches an existing inclusion rule.
- Avoid unnecessary changes to an existing endpoint configuration.

### Analytical Objectives

By completing this lab, the analyst should be able to:

- Explain the difference between EPP and EDR.
- Describe how endpoint telemetry supports detection and investigation.
- Identify the limitations of relying on a single event.
- Distinguish confirmed observations from assumptions.
- Explain why missing telemetry does not necessarily mean missing activity.
- Document investigation findings and unresolved questions accurately.

### Expected Deliverables

- Sysmon service and configuration validation.
- Process creation event review.
- File creation event review.
- Network connection and DNS query review.
- Evidence of successful Event ID 11 validation.
- Investigation notes.
- Troubleshooting notes.
- Activity timeline.

### Completion Criteria

The lab is considered complete when:

- Sysmon service and configuration have been inspected.
- Controlled endpoint activity has been generated.
- Relevant Sysmon events have been queried.
- The missing `.txt` Event ID 11 record has been investigated.
- A matching `.ps1` test has successfully generated Event ID 11.
- DNS and network telemetry have been examined.
- Available evidence has been documented.
- Findings and limitations have been clearly distinguished.

### Learning Outcome

The analyst should be able to explain how endpoint telemetry is collected, how configuration affects event visibility, and how multiple endpoint events can be correlated to support a basic EDR-style investigation.

## Lab Scenario

### Scenario: Endpoint Activity Monitoring and Telemetry Validation

You are working as a junior SOC analyst responsible for understanding endpoint activity and validating the telemetry available from a Windows workstation.

The workstation has Sysmon installed and is configured to collect selected endpoint events. Your task is to examine the available telemetry, generate controlled activity, and determine whether the expected events are being recorded.

The objective is not to investigate a confirmed malware infection. Instead, this is a controlled exercise designed to simulate the initial telemetry validation and investigation activities that an analyst may perform when onboarding an endpoint or reviewing its monitoring coverage.

### Investigation Situation

During the exercise, you launch Notepad and create a harmless text file in the Lab02 evidence directory.

The file is created successfully, but the expected Sysmon Event ID 11 record is not returned when you search for it.

This raises an important investigation question:

**Did Sysmon fail to record the activity, or did the active configuration prevent the event from being collected?**

Rather than immediately changing the configuration or assuming that Sysmon is malfunctioning, you must inspect the service status, review the active configuration, and understand the applicable FileCreate inclusion rules.

You then create a harmless PowerShell script file to test whether Event ID 11 is working for a file type covered by the existing configuration.

### Investigation Tasks

1. Verify that the Sysmon service is running and identify the active configuration.
2. Generate controlled process activity by launching Notepad.
3. Create a harmless text file and verify that it exists.
4. Search the Sysmon Operational log for the expected process and file creation events.
5. Investigate the missing Event ID 11 record by reviewing the active configuration.
6. Create a harmless `.ps1` file and validate the FileCreate inclusion rule.
7. Perform a DNS lookup for `example.com` and examine the corresponding Sysmon telemetry.
8. Review a network connection event and identify the process and destination details.
9. Correlate relevant records using ProcessGuid, ProcessId, timestamps, and image paths.
10. Document the findings, evidence, and telemetry limitations.

### Expected Investigation Challenge

The main challenge is understanding that successful file creation and successful event collection are two different things.

The endpoint may perform an activity even when the configured telemetry does not record it.

An analyst must therefore consider the sensor configuration and collection coverage before concluding that an event is missing because of a sensor failure.

### Expected Outcome

By completing the exercise, the analyst should establish that:

- Sysmon is running and collecting selected endpoint events.
- The initial `.txt` file was created, but no matching Event ID 11 was recorded.
- The active FileCreate inclusion rules explain why that file was not captured.
- A `.ps1` file matching an existing inclusion rule successfully generates Event ID 11.
- DNS and network activity can be examined through their corresponding Sysmon event types.
- ProcessGuid and other event metadata can support correlation between records.

### Investigation Boundaries

This scenario uses harmless, controlled endpoint activity.

The exercise does not involve malware execution, exploitation, unauthorized access, or deliberate endpoint compromise.

No Sysmon configuration replacement, endpoint isolation, process termination, quarantine, or remediation is performed.

The analyst must avoid treating ordinary process, DNS, or network activity as malicious without additional supporting evidence.

### Final Analyst Question

**If an endpoint activity is confirmed to have occurred but the expected telemetry event is missing, what should an analyst validate before declaring the monitoring system faulty?**

The expected answer should consider sensor health, event configuration, inclusion and exclusion rules, collection scope, query parameters, and evidence retention.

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

