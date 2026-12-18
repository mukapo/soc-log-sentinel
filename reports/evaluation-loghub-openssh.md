# Rule Evaluation Report — `loghub-openssh`

## Run Metadata

- **Dataset:** Loghub (logpai/loghub) — OpenSSH_2k.log (`OpenSSH_2k.log`)
- **Licence:** MIT
- **Fetch command:** `python3 scripts/fetch_datasets.py --dataset loghub-openssh`
- **Evaluation command:** `python3 scripts/evaluate.py --dataset loghub-openssh --threshold 4`
- **Raw log lines:** 2,000
- **Normalized events scanned:** 1,015
- **Brute-force threshold (`--threshold`):** 4
- **Total alerts fired:** 39
- **Headline result:** Measured rules: **2 of 10** — 39 measured alerts (39 TP, 0 FP), precision **100.0%** (unmeasured rules excluded; 0 unmeasured alerts)
- **Generated:** 2026-12-18 11:09 UTC

## Per-Rule Precision Table (`SOC-001` .. `SOC-010`)

| Rule ID | Rule Name | MITRE | Expected Telemetry | Events Scanned | Alerts Fired | Confirmed TP | False Positives | Unmeasured | Precision |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SOC-001` | Brute Force / Credential Stuffing | `T1110.001` | Auth (Windows 4625 / Linux SSH) | 1,015 | 30 | 30 | 0 | 0 | 100.0% |
| `SOC-002` | Potential Compromise After Brute Force | `T1078` | Auth (4625 -> 4624 / SSH) | 1,015 | 0 | 0 | 0 | 0 | N/A |
| `SOC-003` | Unauthorized Local Account Creation | `T1136` | Windows Security (4720) | 1,015 | 0 | 0 | 0 | 0 | N/A |
| `SOC-004` | Privileged Group Membership Escalation | `T1098` | Windows Security (4732) | 1,015 | 0 | 0 | 0 | 0 | N/A |
| `SOC-005` | Security Audit Log Cleared | `T1070.001` | Windows Security (1102) | 1,015 | 0 | 0 | 0 | 0 | N/A |
| `SOC-006` | Obfuscated or Encoded PowerShell Execution | `T1059.001` | Windows Process/PowerShell | 1,015 | 0 | 0 | 0 | 0 | N/A |
| `SOC-007` | Suspicious Linux Privilege Escalation via Sudo | `T1548.003` | Linux sudo / auth.log | 1,015 | 0 | 0 | 0 | 0 | N/A |
| `SOC-008` | Password Spraying Across Multiple Accounts | `T1110.003` | Auth (Windows 4625 / Linux SSH) | 1,015 | 9 | 9 | 0 | 0 | 100.0% |
| `SOC-009` | Web Application Exploit Attempt | `T1190` | HTTP Access Logs | 1,015 | 0 | 0 | 0 | 0 | N/A |
| `SOC-010` | Automated Web Reconnaissance Scanner | `T1595.003` | HTTP Access Logs | 1,015 | 0 | 0 | 0 | 0 | N/A |

## Rules not measured on this dataset

| Rule ID | Rule Name | Reason Not Measured |
| :--- | :--- | :--- |
| `SOC-002` | Potential Compromise After Brute Force | Telemetry present (SSH auth), but 0 post-brute-force successful logins occurred in this log. |
| `SOC-003` | Unauthorized Local Account Creation | Dataset contains OpenSSH authentication logs only; does not contain this rule's telemetry layer. |
| `SOC-004` | Privileged Group Membership Escalation | Dataset contains OpenSSH authentication logs only; does not contain this rule's telemetry layer. |
| `SOC-005` | Security Audit Log Cleared | Dataset contains OpenSSH authentication logs only; does not contain this rule's telemetry layer. |
| `SOC-006` | Obfuscated or Encoded PowerShell Execution | Dataset contains OpenSSH authentication logs only; does not contain this rule's telemetry layer. |
| `SOC-007` | Suspicious Linux Privilege Escalation via Sudo | No sudo commands present in OpenSSH-only log. |
| `SOC-009` | Web Application Exploit Attempt | Dataset contains OpenSSH authentication logs only; does not contain this rule's telemetry layer. |
| `SOC-010` | Automated Web Reconnaissance Scanner | Dataset contains OpenSSH authentication logs only; does not contain this rule's telemetry layer. |

## False-Positive Analysis

No false positives were identified under the evaluation criteria for this dataset.

## Before and after the parser fix

Baseline before `fix PAM unknown-user attribution in parser` (`commit da4d969`) versus current code (`commit 7905e67`+):

| Metric | Before Parser Fix | After Parser Fix | Delta |
| :--- | ---: | ---: | ---: |
| Normalized events scanned | 1,125 | 1,015 | -110 |
| Total alerts fired | 48 | 39 | -9 |
| `SOC-001` (Fired / TP / FP / Precision) | 36 / 30 / 6 / 83.3% | 30 / 30 / 0 / 100.0% | -6 FP (+16.7 pp) |
| `SOC-008` (Fired / TP / FP / Precision) | 12 / 9 / 3 / 75.0% | 9 / 9 / 0 / 100.0% | -3 FP (+25.0 pp) |
| **Overall (measured rules: 2 of 10)** | **48 / 39 TP / 9 FP / 81.2%** | **39 / 39 TP / 0 FP / 100.0%** | **-9 FP (+18.8 pp)** |

**Effect on `SOC-008` account counts:** Removing username-less `pam_unix` lines reduces each spraying IP's distinct-account count by 1 wherever the synthetic `unknown` placeholder had been included (for example, `112.95.230.3` changes from 4 to 3 real accounts: `pgadmin, root, utsims`). Three IPs that probed only 2 real accounts (`195.154.37.122`, `104.192.3.34`, `202.100.179.208`) no longer trigger `SOC-008`.
