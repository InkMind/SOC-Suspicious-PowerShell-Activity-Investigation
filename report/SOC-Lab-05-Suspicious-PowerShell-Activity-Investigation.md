# SOC Analyst Practical Lab 05: Suspicious PowerShell Activity Investigation

**Investigation Date:** December 2, 2026  
**Report Date:** December 3, 2026  
**Investigation Type:** PowerShell Activity Detection and Analysis  
**Classification:** Benign — Authorized Controlled Lab Activity  
**Outcome:** Detection and telemetry collection validated

---

## 1. Executive Summary

This investigation evaluated the collection, monitoring, and detection of PowerShell activity on a Windows 11 endpoint using Windows PowerShell Script Block Logging, Sysmon, and Wazuh SIEM.

Controlled PowerShell commands were executed to query a running Notepad process. Windows Event ID 4104 recorded PowerShell script block content, while Sysmon Event ID 1 recorded process creation details, including executable paths, process IDs, command lines, parent processes, user context, and file hashes.

Wazuh received the relevant telemetry and generated detections associated with PowerShell process discovery and PowerShell process execution.

The activity was deliberately generated for this lab. The commands were benign, and the investigation found no evidence establishing malicious activity or an actual security incident.

One historical Sysmon parent-process event was confirmed locally but was not located in the Wazuh searches performed. This is documented as an investigation limitation requiring further validation.

## 2. Investigation Objectives

The objectives were to:

- Generate controlled PowerShell activity on a Windows endpoint.
- Verify PowerShell Script Block Logging.
- Capture process creation telemetry using Sysmon.
- Confirm that Windows security telemetry reaches Wazuh.
- Investigate PowerShell-related detections.
- Examine parent-child process relationships.
- Map observed behavior to MITRE ATT&CK.
- Document findings, limitations, and recommendations.

## 3. Lab Environment and Tools

| Component | Details |
|---|---|
| Endpoint | Windows 11 |
| Computer name | DESKTOP-9RNV8GM |
| Local user | DESKTOP-9RNV8GM\hp |
| Wazuh agent | Windows-Laptop |
| Wazuh agent ID | 001 |
| SIEM | Wazuh |
| Endpoint monitoring | Sysmon v15.22 |
| PowerShell | Windows PowerShell |
| Script logging | PowerShell Operational log |
| Process telemetry | Sysmon Operational log |

### Relevant Windows Event Sources

- **Microsoft-Windows-PowerShell/Operational**
  - Event ID 4104 — PowerShell Script Block Logging.
- **Microsoft-Windows-Sysmon/Operational**
  - Event ID 1 — Process creation.

## 4. Investigation Methodology

### 4.1 Generated controlled PowerShell activity

The following benign script was executed:

```powershell
$labMarker = "SOC-LAB-05-CONTROLLED-TEST-20261202"

Write-Output $labMarker

Get-Process -Name notepad -ErrorAction SilentlyContinue |
Select-Object ProcessName, Id
```

The command produced the following output:

```text
SOC-LAB-05-CONTROLLED-TEST-20261202

ProcessName  Id
-----------  --
Notepad      7572
```

This established a known, controlled activity for validating endpoint logging and SIEM detection.

### 4.2 Verified PowerShell Script Block Logging

Windows PowerShell Event ID 4104 was retrieved from the PowerShell Operational log.

The event contained the controlled script, including the lab marker and the `Get-Process` command.

The corresponding Wazuh event was located using the ScriptBlock ID:

`2b4490bd-f146-430b-ad47-2957aebbdb7c`

Wazuh classified the activity under:

- Rule ID: 91815
- Rule description: Powershell executing process discovery
- Rule level: 4
- MITRE ATT&CK: T1057 — Process Discovery

### 4.3 Investigated Sysmon process creation

A separate PowerShell process was launched using:

```powershell
powershell.exe -NoProfile -Command "Get-Process -Name notepad | Select-Object ProcessName, Id"
```

Sysmon Event ID 1 recorded the process creation.

Important fields included:

| Field | Observed value |
|---|---|
| Process ID | 20092 |
| Parent Process ID | 17516 |
| Image | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| User | DESKTOP-9RNV8GM\hp |
| Integrity level | High |
| Event Record ID | 23401 |
| SHA256 | D8F182560210D43BAAF767D482AD1DC1207372522E91413B9D5E515A875E552D |

The event showed that PowerShell process 20092 was launched by another PowerShell process, PID 17516.

### 4.4 Correlated process creation in Wazuh

The Sysmon event was located in Wazuh using the process ID.

Wazuh generated:

- Rule ID: 92027
- Rule description: Powershell process spawned powershell instance
- Rule level: 4
- MITRE ATT&CK: T1059.001 — PowerShell

The event contained the process ID, parent process ID, command line, executable path, user, and SHA256 hash.

### 4.5 Examined parent-process ancestry

The historical Sysmon Event ID 1 record for PowerShell PID 17516 was retrieved locally.

It showed:

- PowerShell PID 17516
- Parent PID 1552
- Parent image: `C:\Windows\explorer.exe`
- Parent command line: `C:\WINDOWS\Explorer.EXE`
- User: `DESKTOP-9RNV8GM\hp`

The resulting process ancestry was:

```text
explorer.exe (PID 1552)
    |
    └── powershell.exe (PID 17516)
            |
            └── powershell.exe (PID 20092)
```

The parent process creation event was present in the local Sysmon log. However, searches performed in Wazuh did not locate that specific historical event.

This does not establish why the event was absent from the search results. Further investigation would be needed to determine whether the issue relates to collection, ingestion, indexing, or search criteria.

## 5. Evidence and Event Timeline

All times below are local endpoint times.

| Time | Source | Event | Observation |
|---|---|---|---|
| 06:27:49 | Local Sysmon | Event ID 1 | PowerShell PID 17516 created by Explorer PID 1552 |
| 14:48:45 | Windows PowerShell | Event ID 4104 | Controlled script block recorded |
| 14:48:46 | Wazuh | Rule 91815 | Process-discovery detection generated |
| 15:43:18 | Local Sysmon | Event ID 1 | PowerShell child process PID 20092 created |
| 15:43:19 | Wazuh | Rule 91815 | PowerShell command-wrapper script block detected |
| 15:43:20 | Wazuh | Rule 92027 | PowerShell child-process creation detected |
| 15:43:21 | Wazuh | Rule 91815 | Inner `Get-Process` script block detected |

The two later PowerShell script-block events occurred close to the controlled process execution. Their contents were consistent with the commands used in the exercise. Their precise causal relationship was not independently established.

## 6. Technical Findings

### Finding 1 — PowerShell Script Block Logging was operational

Windows Event ID 4104 recorded the controlled PowerShell script.

**Result:** Confirmed.

### Finding 2 — PowerShell script telemetry reached Wazuh

Wazuh received the relevant Event ID 4104 records and generated process-discovery detections under rule 91815.

**Result:** Confirmed.

### Finding 3 — Sysmon process creation monitoring was operational

Sysmon Event ID 1 captured the child PowerShell process, including its process ID, parent process ID, command line, user context, and SHA256 hash.

**Result:** Confirmed.

### Finding 4 — Wazuh detected PowerShell process creation

Wazuh received the child-process event and generated rule 92027, associated with PowerShell execution.

**Result:** Confirmed.

### Finding 5 — A historical parent-process event was not located in Wazuh

The parent PowerShell process creation event was confirmed in the local Sysmon log but was not located through the Wazuh searches performed.

**Result:** Local evidence confirmed; Wazuh visibility for this specific event remains unverified.

### Finding 6 — No malicious activity was established

The PowerShell commands were deliberately executed as part of the lab and queried a benign Notepad process.

The observed activity therefore represents controlled process discovery and PowerShell execution, not a confirmed attack.

**Result:** No confirmed security incident.

## 7. MITRE ATT&CK Mapping

| Technique | Name | Observed behavior |
|---|---|---|
| T1057 | Process Discovery | PowerShell used `Get-Process` to query a running process |
| T1059.001 | PowerShell | PowerShell executed commands and spawned a child PowerShell process |

These mappings describe observed behavior. A MITRE ATT&CK mapping does not, by itself, establish malicious intent.

## 8. Incident Classification

**Classification:** Benign — Authorized Controlled Lab Activity

**Severity:** No confirmed security incident.

**Reasoning:**

- The commands were intentionally generated for this investigation.
- The queried process was Notepad.
- The activity was recorded by Windows and Sysmon.
- Wazuh generated detections for the observed behavior.
- No evidence collected in this exercise established unauthorized execution, compromise, or malicious intent.

The Wazuh rule level of 4 represents the severity assigned by the relevant Wazuh rules. It should not be interpreted as proof of an attack.

## 9. Limitations and Recommendations

### Limitations

1. This exercise tested selected PowerShell behaviors, not every possible malicious PowerShell technique.
2. Detection and logging were validated, but prevention effectiveness was not tested.
3. One historical Sysmon parent-process event was not located in Wazuh searches.
4. The investigation did not establish comprehensive endpoint security or prove that the device is protected against all script-based attacks.

### Recommendations

1. Review Wazuh agent collection settings, agent logs, timestamps, and indexing when investigating the missing parent-process event.
2. Continue validating PowerShell telemetry with additional safe, controlled test cases.
3. Develop additional detections for suspicious PowerShell execution patterns and unusual parent-child process relationships.
4. Maintain Windows security updates and endpoint protection.
5. Conduct a separate endpoint-hardening exercise to assess preventive controls and security configuration.

## 10. Conclusion

This investigation successfully demonstrated the collection and analysis of controlled PowerShell activity using Windows Event ID 4104, Sysmon Event ID 1, and Wazuh SIEM.

PowerShell script content and process creation telemetry were captured locally, and relevant events reached Wazuh, where process-discovery and PowerShell execution detections were generated.

The investigation also demonstrated the value of examining process ancestry and correlating endpoint evidence with SIEM records. A specific historical parent-process event was available locally but was not located in Wazuh searches, providing an area for further investigation.

The observed activity was benign and intentionally generated. No confirmed security incident was identified.

**Final outcome:** Successful validation of selected PowerShell logging, process monitoring, and Wazuh detection capabilities.

---

## 11. Evidence Index

The following screenshots document the investigation:

| Evidence | Filename |
|---|---|
| 01 | `01-windows-powershell-4104-event.png` |
| 02 | `02-wazuh-powershell-4104-alert.png` |
| 03 | `03-wazuh-scriptblock-details.png` |
| 04 | `04-wazuh-mitre-process-discovery.png` |
| 05 | `05-windows-controlled-test-output.png` |
| 06 | `06-sysmon-process-creation-event.png` |
| 07 | `07-wazuh-process-creation-alert.png` |
| 08 | `08-wazuh-process-parent-child-details.png` |
| 09 | `09-sysmon-parent-process-creation.png` |
| 10 | `10-wazuh-powershell-detection-overview.png` |
| 11 | `11-wazuh-scriptblock-command-correlation.png` |
| 12A | `12A-wazuh-event-4104-details.png` |
| 12B | `12B-wazuh-event-detection-classification.png` |

**Evidence total:** 13 screenshot files across 12 numbered evidence sets.

**Investigation status:** Completed — report ready for review and publication.
