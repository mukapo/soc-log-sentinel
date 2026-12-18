# Rule Evaluation Report — `mordor-security`

## Run Metadata

- **Dataset:** OTRF Security-Datasets (Mordor) — Empire Schtasks (T1059.001/T1053) + BITSAdmin/EventLog Clear (T1070.001) (`mordor_security.json`)
- **Licence:** GPL-3.0
- **Fetch command:** `python3 scripts/fetch_datasets.py --dataset mordor-security`
- **Evaluation command:** `python3 scripts/evaluate.py --dataset mordor-security --threshold 4`
- **Raw log lines:** 777,701
- **Normalized events scanned:** 59,823
- **Brute-force threshold (`--threshold`):** 4
- **Total alerts fired:** 9
- **Headline result:** Measured rules: **1 of 10** — 6 measured alerts (2 TP, 4 FP), precision **33.3%** (unmeasured rules excluded; 3 unmeasured alerts)
- **Generated:** 2026-12-18 14:48 UTC

## Per-Rule Precision Table (`SOC-001` .. `SOC-010`)

| Rule ID | Rule Name | MITRE | Expected Telemetry | Events Scanned | Alerts Fired | Confirmed TP | False Positives | Unmeasured | Precision |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SOC-001` | Brute Force / Credential Stuffing | `T1110.001` | Auth (Windows 4625 / Linux SSH) | 59,823 | 0 | 0 | 0 | 0 | N/A |
| `SOC-002` | Potential Compromise After Brute Force | `T1078` | Auth (4625 -> 4624 / SSH) | 59,823 | 0 | 0 | 0 | 0 | N/A |
| `SOC-003` | Unauthorized Local Account Creation | `T1136` | Windows Security (4720) | 59,823 | 0 | 0 | 0 | 0 | N/A |
| `SOC-004` | Privileged Group Membership Escalation | `T1098` | Windows Security (4732) | 59,823 | 0 | 0 | 0 | 0 | N/A |
| `SOC-005` | Security Audit Log Cleared | `T1070.001` | Windows Security (1102) | 59,823 | 1 | 0 | 0 | 1 | N/A |
| `SOC-006` | Obfuscated or Encoded PowerShell Execution | `T1059.001` | Windows Process/PowerShell | 59,823 | 8 | 2 | 4 | 2 | 33.3% |
| `SOC-007` | Suspicious Linux Privilege Escalation via Sudo | `T1548.003` | Linux sudo / auth.log | 59,823 | 0 | 0 | 0 | 0 | N/A |
| `SOC-008` | Password Spraying Across Multiple Accounts | `T1110.003` | Auth (Windows 4625 / Linux SSH) | 59,823 | 0 | 0 | 0 | 0 | N/A |
| `SOC-009` | Web Application Exploit Attempt | `T1190` | HTTP Access Logs | 59,823 | 0 | 0 | 0 | 0 | N/A |
| `SOC-010` | Automated Web Reconnaissance Scanner | `T1595.003` | HTTP Access Logs | 59,823 | 0 | 0 | 0 | 0 | N/A |

## Rules not measured on this dataset

| Rule ID | Rule Name | Reason Not Measured |
| :--- | :--- | :--- |
| `SOC-001` | Brute Force / Credential Stuffing | OTRF Mordor Windows dataset does not contain this rule's attack or telemetry layer. |
| `SOC-002` | Potential Compromise After Brute Force | OTRF Mordor Windows dataset does not contain this rule's attack or telemetry layer. |
| `SOC-003` | Unauthorized Local Account Creation | Windows Security telemetry present, but this Mordor run (Empire Schtasks + BITSAdmin) did not execute Event ID 4720. |
| `SOC-004` | Privileged Group Membership Escalation | Windows Security telemetry present, but this Mordor run did not execute Event ID 4732. |
| `SOC-005` | Security Audit Log Cleared | Fired 1 alert(s), all classified as UNMEASURED (insufficient context in raw logs to grade TP/FP). |
| `SOC-007` | Suspicious Linux Privilege Escalation via Sudo | OTRF Mordor Windows dataset does not contain this rule's attack or telemetry layer. |
| `SOC-008` | Password Spraying Across Multiple Accounts | OTRF Mordor Windows dataset does not contain this rule's attack or telemetry layer. |
| `SOC-009` | Web Application Exploit Attempt | OTRF Mordor Windows dataset does not contain this rule's attack or telemetry layer. |
| `SOC-010` | Automated Web Reconnaissance Scanner | OTRF Mordor Windows dataset does not contain this rule's attack or telemetry layer. |

## False-Positive Analysis

| Rule ID | Source IP / Host | Reported User(s) | Root Cause |
| :--- | :--- | :--- | :--- |
| `SOC-006` | `127.0.0.1` | `SYSTEM` | Encoded PowerShell executed by known endpoint-management/automation account. |
| `SOC-006` | `127.0.0.1` | `SYSTEM` | Encoded PowerShell executed by known endpoint-management/automation account. |
| `SOC-006` | `127.0.0.1` | `SYSTEM` | Encoded PowerShell executed by known endpoint-management/automation account. |
| `SOC-006` | `127.0.0.1` | `SYSTEM` | Encoded PowerShell executed by known endpoint-management/automation account. |
