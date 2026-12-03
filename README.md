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

## Evidence

Screenshots documenting the investigation are available in the [`evidence/`](evidence/) directory.

The evidence includes:

- Windows PowerShell Event ID 4104
- Wazuh PowerShell detections
- Script block details
- MITRE ATT&CK classification
- Sysmon process creation
- Wazuh process creation alert
- Parent-child process analysis
- PowerShell detection overview

## Conclusion

This lab successfully validated selected PowerShell logging, Sysmon process monitoring, and Wazuh detection capabilities.

The activity was intentionally generated for testing and was classified as benign. The investigation also identified an area requiring further validation: a historical parent-process event visible locally in Sysmon but not located in the Wazuh searches performed.

## Disclaimer

This project was conducted in a controlled personal lab environment using benign commands. It is intended for cybersecurity education and SOC investigation practice.
