# Rule Evaluation Report — `loghub-windows`

## Run Metadata

- **Dataset:** Loghub (logpai/loghub) — Windows_2k.log (`Windows_2k.log`)
- **Licence:** MIT
- **Fetch command:** `python3 scripts/fetch_datasets.py --dataset loghub-windows`
- **Evaluation command:** `python3 scripts/evaluate.py --dataset loghub-windows --threshold 4`
- **Raw log lines:** 2,000
- **Normalized events scanned:** 0
- **Brute-force threshold (`--threshold`):** 4
- **Total alerts fired:** 0
- **Headline result:** Measured rules: **0 of 10** — 0 measured alerts (0 TP, 0 FP), precision **N/A** (unmeasured rules excluded; 0 unmeasured alerts)
- **Generated:** 2026-12-18 11:08 UTC

## Per-Rule Precision Table (`SOC-001` .. `SOC-010`)

| Rule ID | Rule Name | MITRE | Expected Telemetry | Events Scanned | Alerts Fired | Confirmed TP | False Positives | Unmeasured | Precision |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SOC-001` | Brute Force / Credential Stuffing | `T1110.001` | Auth (Windows 4625 / Linux SSH) | 0 | 0 | 0 | 0 | 0 | N/A |
| `SOC-002` | Potential Compromise After Brute Force | `T1078` | Auth (4625 -> 4624 / SSH) | 0 | 0 | 0 | 0 | 0 | N/A |
| `SOC-003` | Unauthorized Local Account Creation | `T1136` | Windows Security (4720) | 0 | 0 | 0 | 0 | 0 | N/A |
| `SOC-004` | Privileged Group Membership Escalation | `T1098` | Windows Security (4732) | 0 | 0 | 0 | 0 | 0 | N/A |
| `SOC-005` | Security Audit Log Cleared | `T1070.001` | Windows Security (1102) | 0 | 0 | 0 | 0 | 0 | N/A |
| `SOC-006` | Obfuscated or Encoded PowerShell Execution | `T1059.001` | Windows Process/PowerShell | 0 | 0 | 0 | 0 | 0 | N/A |
| `SOC-007` | Suspicious Linux Privilege Escalation via Sudo | `T1548.003` | Linux sudo / auth.log | 0 | 0 | 0 | 0 | 0 | N/A |
| `SOC-008` | Password Spraying Across Multiple Accounts | `T1110.003` | Auth (Windows 4625 / Linux SSH) | 0 | 0 | 0 | 0 | 0 | N/A |
| `SOC-009` | Web Application Exploit Attempt | `T1190` | HTTP Access Logs | 0 | 0 | 0 | 0 | 0 | N/A |
| `SOC-010` | Automated Web Reconnaissance Scanner | `T1595.003` | HTTP Access Logs | 0 | 0 | 0 | 0 | 0 | N/A |

## Rules not measured on this dataset

| Rule ID | Rule Name | Reason Not Measured |
| :--- | :--- | :--- |
| `SOC-001` | Brute Force / Credential Stuffing | Loghub Windows_2k.log contains CBS servicing logs only; no Security Event IDs or auth/HTTP telemetry. |
| `SOC-002` | Potential Compromise After Brute Force | Loghub Windows_2k.log contains CBS servicing logs only; no Security Event IDs or auth/HTTP telemetry. |
| `SOC-003` | Unauthorized Local Account Creation | Detection/telemetry gap: Loghub Windows_2k.log contains CBS servicing logs, not Windows Security Event ID 4720. |
| `SOC-004` | Privileged Group Membership Escalation | Detection/telemetry gap: Loghub Windows_2k.log contains CBS servicing logs, not Windows Security Event ID 4732. |
| `SOC-005` | Security Audit Log Cleared | Detection/telemetry gap: Loghub Windows_2k.log contains CBS servicing logs, not Windows Security Event ID 1102. |
| `SOC-006` | Obfuscated or Encoded PowerShell Execution | Detection/telemetry gap: Loghub Windows_2k.log contains CBS servicing logs, not PowerShell/4688 process logs. |
| `SOC-007` | Suspicious Linux Privilege Escalation via Sudo | Loghub Windows_2k.log contains CBS servicing logs only; no Security Event IDs or auth/HTTP telemetry. |
| `SOC-008` | Password Spraying Across Multiple Accounts | Loghub Windows_2k.log contains CBS servicing logs only; no Security Event IDs or auth/HTTP telemetry. |
| `SOC-009` | Web Application Exploit Attempt | Loghub Windows_2k.log contains CBS servicing logs only; no Security Event IDs or auth/HTTP telemetry. |
| `SOC-010` | Automated Web Reconnaissance Scanner | Loghub Windows_2k.log contains CBS servicing logs only; no Security Event IDs or auth/HTTP telemetry. |

## False-Positive Analysis

No false positives were identified under the evaluation criteria for this dataset.
