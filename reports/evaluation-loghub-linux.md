# Rule Evaluation Report — `loghub-linux`

## Run Metadata

- **Dataset:** Loghub (logpai/loghub) — Linux_2k.log (`Linux_2k.log`)
- **Licence:** MIT
- **Fetch command:** `python3 scripts/fetch_datasets.py --dataset loghub-linux`
- **Evaluation command:** `python3 scripts/evaluate.py --dataset loghub-linux --threshold 4`
- **Raw log lines:** 2,000
- **Normalized events scanned:** 489
- **Brute-force threshold (`--threshold`):** 4
- **Total alerts fired:** 42 (28 TP / 14 FP — overall precision: **66.7%**)
- **Generated:** 2026-12-18 09:50 UTC

## Per-Rule Precision Table (`SOC-001` .. `SOC-010`)

| Rule ID | Rule Name | MITRE | Expected Telemetry | Events Scanned | Alerts Fired | Confirmed TP | False Positives | Precision |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `SOC-001` | Brute Force / Credential Stuffing | `T1110.001` | Auth (Windows 4625 / Linux SSH) | 489 | 42 | 28 | 14 | 66.7% |
| `SOC-002` | Potential Compromise After Brute Force | `T1078` | Auth (4625 -> 4624 / SSH) | 489 | 0 | 0 | 0 | N/A |
| `SOC-003` | Unauthorized Local Account Creation | `T1136` | Windows Security (4720) | 489 | 0 | 0 | 0 | N/A |
| `SOC-004` | Privileged Group Membership Escalation | `T1098` | Windows Security (4732) | 489 | 0 | 0 | 0 | N/A |
| `SOC-005` | Security Audit Log Cleared | `T1070.001` | Windows Security (1102) | 489 | 0 | 0 | 0 | N/A |
| `SOC-006` | Obfuscated or Encoded PowerShell Execution | `T1059.001` | Windows Process/PowerShell | 489 | 0 | 0 | 0 | N/A |
| `SOC-007` | Suspicious Linux Privilege Escalation via Sudo | `T1548.003` | Linux sudo / auth.log | 489 | 0 | 0 | 0 | N/A |
| `SOC-008` | Password Spraying Across Multiple Accounts | `T1110.003` | Auth (Windows 4625 / Linux SSH) | 489 | 0 | 0 | 0 | N/A |
| `SOC-009` | Web Application Exploit Attempt | `T1190` | HTTP Access Logs | 489 | 0 | 0 | 0 | N/A |
| `SOC-010` | Automated Web Reconnaissance Scanner | `T1595.003` | HTTP Access Logs | 489 | 0 | 0 | 0 | N/A |

> **Note on `N/A` rows:** Rules showing `0` alerts fired and `N/A` precision either had no matching attacks in this log file (for example, `SOC-002` had no post-brute-force successful logins) or target a different telemetry layer (Windows Event Logs or HTTP access logs) that is not present in this dataset.

## False-Positive Analysis

All **14** false positives in this run trace back to a single parser behavior: OpenSSH logs emit paired `pam_unix(sshd:auth): authentication failure` lines (with no `user=` field) alongside `Failed password for invalid user <name>` lines. `src/detector.py` normalizes the username-less PAM line to `user="unknown"`, which creates synthetic `SOC-001` alerts for `unknown` and inflates the distinct-account count in `SOC-008`.

| Rule ID | Source IP / Host | Reported User(s) | Root Cause |
| :--- | :--- | :--- | :--- |
| `SOC-001` | `zummit.com` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `210.229.150.228` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `c9063558.virtua.com.br` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `211-76-104-65.ebix.net.tw` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `218.55.234.102` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `218.188.2.4` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `061092085098.ctinets.com` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `d211-116-254-214.rev.krline.net` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `adsl-70-242-75-179.dsl.ksc2mo.swbell.net` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `65.166.159.14` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `ip-216-69-169-168.ip.secureserver.net` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `massive.merukuru.org` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `211.115.206.155` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
| `SOC-001` | `biblioteka.wsi.edu.pl` | `unknown` | Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'. |
