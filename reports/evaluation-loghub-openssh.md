# Rule Evaluation Report — `loghub-openssh`

## Run Metadata

- **Dataset:** Loghub (logpai/loghub) — OpenSSH_2k.log (`OpenSSH_2k.log`)
- **Licence:** MIT
- **Fetch command:** `python3 scripts/fetch_datasets.py --dataset loghub-openssh`
- **Evaluation command:** `python3 scripts/evaluate.py --dataset loghub-openssh --threshold 4`
- **Raw log lines:** 2,000
- **Normalized events scanned:** 1,125
- **Brute-force threshold (`--threshold`):** 4
- **Total alerts fired:** 48 (39 TP / 9 FP — overall precision: **81.2%**)
- **Generated:** 2026-12-18 09:50 UTC

## Per-Rule Precision Table (`SOC-001` .. `SOC-010`)

| Rule ID | Rule Name | MITRE | Expected Telemetry | Events Scanned | Alerts Fired | Confirmed TP | False Positives | Precision |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `SOC-001` | Brute Force / Credential Stuffing | `T1110.001` | Auth (Windows 4625 / Linux SSH) | 1,125 | 36 | 30 | 6 | 83.3% |
| `SOC-002` | Potential Compromise After Brute Force | `T1078` | Auth (4625 -> 4624 / SSH) | 1,125 | 0 | 0 | 0 | N/A |
| `SOC-003` | Unauthorized Local Account Creation | `T1136` | Windows Security (4720) | 1,125 | 0 | 0 | 0 | N/A |
| `SOC-004` | Privileged Group Membership Escalation | `T1098` | Windows Security (4732) | 1,125 | 0 | 0 | 0 | N/A |
| `SOC-005` | Security Audit Log Cleared | `T1070.001` | Windows Security (1102) | 1,125 | 0 | 0 | 0 | N/A |
| `SOC-006` | Obfuscated or Encoded PowerShell Execution | `T1059.001` | Windows Process/PowerShell | 1,125 | 0 | 0 | 0 | N/A |
| `SOC-007` | Suspicious Linux Privilege Escalation via Sudo | `T1548.003` | Linux sudo / auth.log | 1,125 | 0 | 0 | 0 | N/A |
| `SOC-008` | Password Spraying Across Multiple Accounts | `T1110.003` | Auth (Windows 4625 / Linux SSH) | 1,125 | 12 | 9 | 3 | 75.0% |
| `SOC-009` | Web Application Exploit Attempt | `T1190` | HTTP Access Logs | 1,125 | 0 | 0 | 0 | N/A |
| `SOC-010` | Automated Web Reconnaissance Scanner | `T1595.003` | HTTP Access Logs | 1,125 | 0 | 0 | 0 | N/A |

> **Note on `N/A` rows:** Rules showing `0` alerts fired and `N/A` precision either had no matching attacks in this log file (for example, `SOC-002` had no post-brute-force successful logins) or target a different telemetry layer (Windows Event Logs or HTTP access logs) that is not present in this dataset.

## False-Positive Analysis

All **9** false positives in this run trace back to a single parser behavior: OpenSSH logs emit paired `pam_unix(sshd:auth): authentication failure` lines (with no `user=` field) alongside `Failed password for invalid user <name>` lines. `src/detector.py` normalizes the username-less PAM line to `user="unknown"`, which creates synthetic `SOC-001` alerts for `unknown` and inflates the distinct-account count in `SOC-008`.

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
