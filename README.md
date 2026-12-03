# SOC Analyst Practical Lab 05: Suspicious PowerShell Activity Investigation

## Overview

This project documents a controlled investigation of PowerShell activity on a Windows 11 endpoint using Sysmon and Wazuh SIEM.

The objective was to validate PowerShell Script Block Logging, capture process creation events, investigate PowerShell-related detections, and correlate endpoint telemetry with Wazuh alerts.

**Investigation outcome:** Benign controlled activity. No confirmed security incident.

## Objectives

- Generate controlled PowerShell activity.
- Verify Windows Event ID 4104 logging.
- Capture process creation using Sysmon Event ID 1.
- Investigate endpoint telemetry in Wazuh.
- Examine parent-child process relationships.
- Map observed behavior to MITRE ATT&CK.
- Document findings and investigation limitations.

## Tools and Technologies

- Windows 11
- Windows PowerShell
- Sysmon v15.22
- Wazuh SIEM
- Windows Event Viewer
- MITRE ATT&CK

## Key Findings

| Area | Finding |
|---|---|
| PowerShell logging | Event ID 4104 successfully recorded script block content |
| Process monitoring | Sysmon Event ID 1 captured PowerShell process creation |
| SIEM visibility | Relevant PowerShell and process events reached Wazuh |
| Process discovery | Wazuh rule 91815 generated detections |
| PowerShell execution | Wazuh rule 92027 detected PowerShell spawning another PowerShell process |
| Process ancestry | Parent-child relationship was established using local Sysmon evidence |
| Investigation limitation | One historical parent-process event was not located in Wazuh searches |

## MITRE ATT&CK Mapping

- **T1057 — Process Discovery**
- **T1059.001 — PowerShell**

These techniques describe the observed behavior and do not imply malicious activity.

## Investigation Report

The full investigation report, including methodology, timeline, technical findings, limitations, and recommendations, is available here:

[Read the Full Investigation Report](report/SOC-Lab-05-Suspicious-PowerShell-Activity-Investigation.md)

## Evidence and Investigation Screenshots

The following screenshots document the investigation, from Windows event collection to Wazuh detection and process analysis.

### 1. PowerShell Script Block Logging

![Windows PowerShell Event ID 4104](evidence/01-windows-powershell-4104-event.png)

### 2. Wazuh PowerShell Detection

![Wazuh PowerShell 4104 Alert](evidence/02-wazuh-powershell-4104-alert.png)

![Wazuh Script Block Details](evidence/03-wazuh-scriptblock-details.png)

![MITRE Process Discovery Classification](evidence/04-wazuh-mitre-process-discovery.png)

### 3. Controlled PowerShell Test

![Windows Controlled Test Output](evidence/05-windows-controlled-test-output.png)

### 4. Sysmon Process Creation

![Sysmon Process Creation Event](evidence/06-sysmon-process-creation-event.png)

![Wazuh Process Creation Alert](evidence/07-wazuh-process-creation-alert.png)

![Wazuh Parent Child Process Details](evidence/08-wazuh-process-parent-child-details.png)

### 5. Parent Process Investigation

![Sysmon Parent Process Creation](evidence/09-sysmon-parent-process-creation.png)

### 6. Wazuh Detection Correlation

![Wazuh PowerShell Detection Overview](evidence/10-wazuh-powershell-detection-overview.png)

![Wazuh Script Block Command Correlation](evidence/11-wazuh-scriptblock-command-correlation.png)

![Wazuh Event 4104 Details](evidence/12A-wazuh-event-4104-details.png)

![Wazuh Event Detection Classification](evidence/12B-wazuh-event-detection-classification.png)


## Conclusion

This lab successfully validated selected PowerShell logging, Sysmon process monitoring, and Wazuh detection capabilities.

The activity was intentionally generated for testing and was classified as benign. The investigation also identified an area requiring further validation: a historical parent-process event visible locally in Sysmon but not located in the Wazuh searches performed.

## Disclaimer

This project was conducted in a controlled personal lab environment using benign commands. It is intended for cybersecurity education and SOC investigation practice.
