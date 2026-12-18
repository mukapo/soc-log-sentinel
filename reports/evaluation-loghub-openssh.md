# Rule Evaluation Report — `loghub-openssh`

## Run Metadata

- **Dataset:** Loghub (logpai/loghub) — OpenSSH_2k.log (`OpenSSH_2k.log`)
- **Licence:** MIT
- **Fetch command:** `python3 scripts/fetch_datasets.py --dataset loghub-openssh`
- **Evaluation command:** `python3 scripts/evaluate.py --dataset loghub-openssh --threshold 4`
- **Raw log lines:** 2,000
- **Normalized events scanned:** 1,125
- **Brute-force threshold (`--threshold`):** 4
- **Total alerts fired:** 48
- **Headline result:** Measured rules: **2 of 10** — 48 measured alerts (39 TP, 9 FP), precision **81.2%** (unmeasured rules excluded; 0 unmeasured alerts)
- **Generated:** 2026-12-18 11:08 UTC

## Per-Rule Precision Table (`SOC-001` .. `SOC-010`)

| Rule ID | Rule Name | MITRE | Expected Telemetry | Events Scanned | Alerts Fired | Confirmed TP | False Positives | Unmeasured | Precision |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SOC-001` | Brute Force / Credential Stuffing | `T1110.001` | Auth (Windows 4625 / Linux SSH) | 1,125 | 36 | 30 | 6 | 0 | 83.3% |
| `SOC-002` | Potential Compromise After Brute Force | `T1078` | Auth (4625 -> 4624 / SSH) | 1,125 | 0 | 0 | 0 | 0 | N/A |
| `SOC-003` | Unauthorized Local Account Creation | `T1136` | Windows Security (4720) | 1,125 | 0 | 0 | 0 | 0 | N/A |
| `SOC-004` | Privileged Group Membership Escalation | `T1098` | Windows Security (4732) | 1,125 | 0 | 0 | 0 | 0 | N/A |
| `SOC-005` | Security Audit Log Cleared | `T1070.001` | Windows Security (1102) | 1,125 | 0 | 0 | 0 | 0 | N/A |
| `SOC-006` | Obfuscated or Encoded PowerShell Execution | `T1059.001` | Windows Process/PowerShell | 1,125 | 0 | 0 | 0 | 0 | N/A |
| `SOC-007` | Suspicious Linux Privilege Escalation via Sudo | `T1548.003` | Linux sudo / auth.log | 1,125 | 0 | 0 | 0 | 0 | N/A |
| `SOC-008` | Password Spraying Across Multiple Accounts | `T1110.003` | Auth (Windows 4625 / Linux SSH) | 1,125 | 12 | 9 | 3 | 0 | 75.0% |
| `SOC-009` | Web Application Exploit Attempt | `T1190` | HTTP Access Logs | 1,125 | 0 | 0 | 0 | 0 | N/A |
| `SOC-010` | Automated Web Reconnaissance Scanner | `T1595.003` | HTTP Access Logs | 1,125 | 0 | 0 | 0 | 0 | N/A |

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

| Rule ID | Source IP / Host | Reported User(s) | Root Cause |
| :--- | :--- | :--- | :--- |
| `SOC-008` | `195.154.37.122` | `support, unknown, uucp` | Only 2 real account(s) (support, uucp); synthetic 'unknown' pushed count to 3. |
| `SOC-008` | `104.192.3.34` | `FILTER, root, unknown` | Only 2 real account(s) (FILTER, root); synthetic 'unknown' pushed count to 3. |
| `SOC-008` | `202.100.179.208` | `chen, cheng, unknown` | Only 2 real account(s) (chen, cheng); synthetic 'unknown' pushed count to 3. |
| `SOC-001` | `5.188.10.180` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `185.190.58.151` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `187.141.143.180` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `ec2-52-80-34-196.cn-north-1.compute.amazonaws.com.cn` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `183.62.140.253` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `103.99.0.122` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
