# Rule Evaluation Report — `csic-2010-web`

## Run Metadata

- **Dataset:** CSIC 2010 HTTP Dataset (anomalousTrafficTest.txt — first 2,000 requests) (`csic_2010_web_2k.log`)
- **Licence:** Academic / Research (CSIC)
- **Fetch command:** `python3 scripts/fetch_datasets.py --dataset csic-2010-web`
- **Evaluation command:** `python3 scripts/evaluate.py --dataset csic-2010-web --threshold 4`
- **Raw log lines:** 2,000
- **Normalized events scanned:** 2,000
- **Brute-force threshold (`--threshold`):** 4
- **Total alerts fired:** 0
- **Headline result:** Measured rules: **0 of 10** — 0 measured alerts (0 TP, 0 FP), precision **N/A** (unmeasured rules excluded; 0 unmeasured alerts)
- **Generated:** 2026-12-18 14:48 UTC

## Per-Rule Precision Table (`SOC-001` .. `SOC-010`)

| Rule ID | Rule Name | MITRE | Expected Telemetry | Events Scanned | Alerts Fired | Confirmed TP | False Positives | Unmeasured | Precision |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SOC-001` | Brute Force / Credential Stuffing | `T1110.001` | Auth (Windows 4625 / Linux SSH) | 2,000 | 0 | 0 | 0 | 0 | N/A |
| `SOC-002` | Potential Compromise After Brute Force | `T1078` | Auth (4625 -> 4624 / SSH) | 2,000 | 0 | 0 | 0 | 0 | N/A |
| `SOC-003` | Unauthorized Local Account Creation | `T1136` | Windows Security (4720) | 2,000 | 0 | 0 | 0 | 0 | N/A |
| `SOC-004` | Privileged Group Membership Escalation | `T1098` | Windows Security (4732) | 2,000 | 0 | 0 | 0 | 0 | N/A |
| `SOC-005` | Security Audit Log Cleared | `T1070.001` | Windows Security (1102) | 2,000 | 0 | 0 | 0 | 0 | N/A |
| `SOC-006` | Obfuscated or Encoded PowerShell Execution | `T1059.001` | Windows Process/PowerShell | 2,000 | 0 | 0 | 0 | 0 | N/A |
| `SOC-007` | Suspicious Linux Privilege Escalation via Sudo | `T1548.003` | Linux sudo / auth.log | 2,000 | 0 | 0 | 0 | 0 | N/A |
| `SOC-008` | Password Spraying Across Multiple Accounts | `T1110.003` | Auth (Windows 4625 / Linux SSH) | 2,000 | 0 | 0 | 0 | 0 | N/A |
| `SOC-009` | Web Application Exploit Attempt | `T1190` | HTTP Access Logs | 2,000 | 0 | 0 | 0 | 0 | N/A |
| `SOC-010` | Automated Web Reconnaissance Scanner | `T1595.003` | HTTP Access Logs | 2,000 | 0 | 0 | 0 | 0 | N/A |

## Rules not measured on this dataset

| Rule ID | Rule Name | Reason Not Measured |
| :--- | :--- | :--- |
| `SOC-001` | Brute Force / Credential Stuffing | Dataset contains HTTP access logs only; does not contain Windows or Linux auth telemetry. |
| `SOC-002` | Potential Compromise After Brute Force | Dataset contains HTTP access logs only; does not contain Windows or Linux auth telemetry. |
| `SOC-003` | Unauthorized Local Account Creation | Dataset contains HTTP access logs only; does not contain Windows or Linux auth telemetry. |
| `SOC-004` | Privileged Group Membership Escalation | Dataset contains HTTP access logs only; does not contain Windows or Linux auth telemetry. |
| `SOC-005` | Security Audit Log Cleared | Dataset contains HTTP access logs only; does not contain Windows or Linux auth telemetry. |
| `SOC-006` | Obfuscated or Encoded PowerShell Execution | Dataset contains HTTP access logs only; does not contain Windows or Linux auth telemetry. |
| `SOC-007` | Suspicious Linux Privilege Escalation via Sudo | Dataset contains HTTP access logs only; does not contain Windows or Linux auth telemetry. |
| `SOC-008` | Password Spraying Across Multiple Accounts | Dataset contains HTTP access logs only; does not contain Windows or Linux auth telemetry. |
| `SOC-009` | Web Application Exploit Attempt | Real detection gap: 2,000 labelled anomalous HTTP requests parsed, but CSIC 2010 payloads are URL-encoded (%3CSCRipt%3E, %27%3B+DROP+) and SOC-009 does not URL-decode request URIs before regex matching. |
| `SOC-010` | Automated Web Reconnaissance Scanner | HTTP access telemetry present, but CSIC 2010 uses standard browser User-Agents rather than offensive scanner UAs (sqlmap/Nikto/Nuclei). |

## False-Positive Analysis

No false positives were identified under the evaluation criteria for this dataset.
