# Rule Evaluation Report — `loghub-linux`

## Run Metadata

- **Dataset:** Loghub (logpai/loghub) — Linux_2k.log (`Linux_2k.log`)
- **Licence:** MIT
- **Fetch command:** `python3 scripts/fetch_datasets.py --dataset loghub-linux`
- **Evaluation command:** `python3 scripts/evaluate.py --dataset loghub-linux --threshold 4`
- **Raw log lines:** 2,000
- **Normalized events scanned:** 372
- **Brute-force threshold (`--threshold`):** 4
- **Total alerts fired:** 28
- **Headline result:** Measured rules: **1 of 10** — 28 measured alerts (28 TP, 0 FP), precision **100.0%** (unmeasured rules excluded; 0 unmeasured alerts)
- **Generated:** 2026-12-18 11:08 UTC

## Per-Rule Precision Table (`SOC-001` .. `SOC-010`)

| Rule ID | Rule Name | MITRE | Expected Telemetry | Events Scanned | Alerts Fired | Confirmed TP | False Positives | Unmeasured | Precision |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SOC-001` | Brute Force / Credential Stuffing | `T1110.001` | Auth (Windows 4625 / Linux SSH) | 372 | 28 | 28 | 0 | 0 | 100.0% |
| `SOC-002` | Potential Compromise After Brute Force | `T1078` | Auth (4625 -> 4624 / SSH) | 372 | 0 | 0 | 0 | 0 | N/A |
| `SOC-003` | Unauthorized Local Account Creation | `T1136` | Windows Security (4720) | 372 | 0 | 0 | 0 | 0 | N/A |
| `SOC-004` | Privileged Group Membership Escalation | `T1098` | Windows Security (4732) | 372 | 0 | 0 | 0 | 0 | N/A |
| `SOC-005` | Security Audit Log Cleared | `T1070.001` | Windows Security (1102) | 372 | 0 | 0 | 0 | 0 | N/A |
| `SOC-006` | Obfuscated or Encoded PowerShell Execution | `T1059.001` | Windows Process/PowerShell | 372 | 0 | 0 | 0 | 0 | N/A |
| `SOC-007` | Suspicious Linux Privilege Escalation via Sudo | `T1548.003` | Linux sudo / auth.log | 372 | 0 | 0 | 0 | 0 | N/A |
| `SOC-008` | Password Spraying Across Multiple Accounts | `T1110.003` | Auth (Windows 4625 / Linux SSH) | 372 | 0 | 0 | 0 | 0 | N/A |
| `SOC-009` | Web Application Exploit Attempt | `T1190` | HTTP Access Logs | 372 | 0 | 0 | 0 | 0 | N/A |
| `SOC-010` | Automated Web Reconnaissance Scanner | `T1595.003` | HTTP Access Logs | 372 | 0 | 0 | 0 | 0 | N/A |

## Rules not measured on this dataset

| Rule ID | Rule Name | Reason Not Measured |
| :--- | :--- | :--- |
| `SOC-002` | Potential Compromise After Brute Force | Telemetry present (Linux auth), but 0 post-brute-force successful logins occurred in this log. |
| `SOC-003` | Unauthorized Local Account Creation | Dataset contains Linux syslog/PAM logs only; does not contain this rule's telemetry layer. |
| `SOC-004` | Privileged Group Membership Escalation | Dataset contains Linux syslog/PAM logs only; does not contain this rule's telemetry layer. |
| `SOC-005` | Security Audit Log Cleared | Dataset contains Linux syslog/PAM logs only; does not contain this rule's telemetry layer. |
| `SOC-006` | Obfuscated or Encoded PowerShell Execution | Dataset contains Linux syslog/PAM logs only; does not contain this rule's telemetry layer. |
| `SOC-007` | Suspicious Linux Privilege Escalation via Sudo | Linux syslog/PAM log contains no sudo privilege-escalation commands. |
| `SOC-008` | Password Spraying Across Multiple Accounts | Telemetry present (Linux auth), but no single IP probed >= 3 distinct accounts. |
| `SOC-009` | Web Application Exploit Attempt | Dataset contains Linux syslog/PAM logs only; does not contain this rule's telemetry layer. |
| `SOC-010` | Automated Web Reconnaissance Scanner | Dataset contains Linux syslog/PAM logs only; does not contain this rule's telemetry layer. |

## False-Positive Analysis

No false positives were identified under the evaluation criteria for this dataset.
