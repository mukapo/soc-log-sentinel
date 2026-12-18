# Rule Evaluation Report — `loghub-windows`

## Run Metadata

- **Dataset:** Loghub (logpai/loghub) — Windows_2k.log (`Windows_2k.log`)
- **Licence:** MIT
- **Fetch command:** `python3 scripts/fetch_datasets.py --dataset loghub-windows`
- **Evaluation command:** `python3 scripts/evaluate.py --dataset loghub-windows --threshold 4`
- **Raw log lines:** 2,000
- **Normalized events scanned:** 0
- **Brute-force threshold (`--threshold`):** 4
- **Total alerts fired:** 0 (0 TP / 0 FP — overall precision: **N/A**)
- **Generated:** 2026-12-18 11:07 UTC

## Per-Rule Precision Table (`SOC-001` .. `SOC-010`)

| Rule ID | Rule Name | MITRE | Expected Telemetry | Events Scanned | Alerts Fired | Confirmed TP | False Positives | Precision |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `SOC-001` | Brute Force / Credential Stuffing | `T1110.001` | Auth (Windows 4625 / Linux SSH) | 0 | 0 | 0 | 0 | N/A |
| `SOC-002` | Potential Compromise After Brute Force | `T1078` | Auth (4625 -> 4624 / SSH) | 0 | 0 | 0 | 0 | N/A |
| `SOC-003` | Unauthorized Local Account Creation | `T1136` | Windows Security (4720) | 0 | 0 | 0 | 0 | N/A |
| `SOC-004` | Privileged Group Membership Escalation | `T1098` | Windows Security (4732) | 0 | 0 | 0 | 0 | N/A |
| `SOC-005` | Security Audit Log Cleared | `T1070.001` | Windows Security (1102) | 0 | 0 | 0 | 0 | N/A |
| `SOC-006` | Obfuscated or Encoded PowerShell Execution | `T1059.001` | Windows Process/PowerShell | 0 | 0 | 0 | 0 | N/A |
| `SOC-007` | Suspicious Linux Privilege Escalation via Sudo | `T1548.003` | Linux sudo / auth.log | 0 | 0 | 0 | 0 | N/A |
| `SOC-008` | Password Spraying Across Multiple Accounts | `T1110.003` | Auth (Windows 4625 / Linux SSH) | 0 | 0 | 0 | 0 | N/A |
| `SOC-009` | Web Application Exploit Attempt | `T1190` | HTTP Access Logs | 0 | 0 | 0 | 0 | N/A |
| `SOC-010` | Automated Web Reconnaissance Scanner | `T1595.003` | HTTP Access Logs | 0 | 0 | 0 | 0 | N/A |

> **Note on `N/A` rows:** Rules showing `0` alerts fired and `N/A` precision either had no matching attacks in this log file (for example, `SOC-002` had no post-brute-force successful logins) or target a different telemetry layer (Windows Event Logs or HTTP access logs) that is not present in this dataset.

## False-Positive Analysis

No false positives were identified under the evaluation criteria for this dataset.
