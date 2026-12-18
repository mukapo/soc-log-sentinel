# Detection Rationale (`SOC-001` .. `SOC-010`)

This document explains each rule implemented in `src/detector.py`: the MITRE ATT&CK technique, why it matters operationally, an exact log line that triggers it, and a realistic benign event that would also trigger a false positive.

---

## `SOC-001` — Brute Force / Credential Stuffing

- **MITRE Technique:** `T1110.001` — Password Guessing (Credential Access)
- **Operational Rationale:** Sustained failed authentication attempts against a single account indicate automated password guessing or credential stuffing. On internet-facing SSH or RDP hosts, unmitigated brute-force traffic risks account lockout (DoS) or eventual credential compromise.
- **Triggering Log Line (4+ occurrences from the same source IP & user):**
  ```text
  Dec 10 07:27:52 LabSZ sshd[24235]: Failed password for root from 112.95.230.3 port 45378 ssh2
  ```
- **Benign False-Positive Case:** A developer whose SSH agent tries 4 cached private keys before falling back to the correct key, or a misconfigured CI/CD service account with an expired password retrying on a cron schedule across the entire log file (because `SOC-001` does not enforce a sliding time window).

---

## `SOC-002` — Potential Compromise After Brute Force

- **MITRE Technique:** `T1078` — Valid Accounts (Initial Access / Credential Access)
- **Operational Rationale:** A successful logon (`4624` or `Accepted password`) immediately following repeated failures from the same IP and username is a high-signal indicator that a guessing or stuffing attack succeeded and an adversary now holds an active session.
- **Triggering Log Line (following 4+ prior `4625` / failed SSH events for the same tuple):**
  ```json
  {"timestamp": "2026-11-16T09:00:05Z", "host": "DC-01", "event_id": 4624, "user": "alice", "source_ip": "1.2.3.4"}
  ```
- **Benign False-Positive Case:** A user who mistypes their password 4 times after a mandatory password rotation and succeeds on the 5th attempt from a corporate VPN egress IP.

---

## `SOC-003` — Unauthorized Local Account Creation

- **MITRE Technique:** `T1136` — Create Account (Persistence)
- **Operational Rationale:** Creating local accounts outside an approved change window is a common persistence mechanism allowing an attacker to maintain access even if the initially compromised domain credential is reset.
- **Triggering Log Line:**
  ```json
  {"timestamp": "2026-11-16T09:05:00Z", "host": "DC-01", "event_id": 4720, "user": "bad_user", "actor": "alice", "source_ip": "1.2.3.4"}
  ```
- **Benign False-Positive Case:** Helpdesk or IT automation provisioning a new employee or break-glass local account via an approved onboarding workflow (the engine has no allowlist for authorized IT actors or change tickets).

---

## `SOC-004` — Privileged Group Membership Escalation

- **MITRE Technique:** `T1098` — Account Manipulation (Privilege Escalation / Persistence)
- **Operational Rationale:** Adding an account to `Administrators`, `Domain Admins`, `Enterprise Admins`, or `sudo` grants full host or domain control and is a critical pivot point in post-exploitation chains.
- **Triggering Log Line:**
  ```json
  {"timestamp": "2026-11-16T09:06:00Z", "host": "DC-01", "event_id": 4732, "user": "bad_user", "actor": "alice", "group": "Administrators", "source_ip": "1.2.3.4"}
  ```
- **Benign False-Positive Case:** A Privileged Identity Management (PIM) or Just-In-Time (JIT) access system temporarily elevating an on-call engineer into `Administrators` for a scheduled maintenance window.

---

## `SOC-005` — Security Audit Log Cleared

- **MITRE Technique:** `T1070.001` — Clear Windows Event Logs (Defense Evasion)
- **Operational Rationale:** Clearing the Windows Security event log (`Event ID 1102`) destroys forensic evidence of lateral movement and persistence. In production environments, manual security log clearing is rarely legitimate.
- **Triggering Log Line:**
  ```json
  {"timestamp": "2026-11-16T09:07:00Z", "host": "DC-01", "event_id": 1102, "user": "bad_user", "source_ip": "127.0.0.1"}
  ```
- **Benign False-Positive Case:** An administrator manually clearing a lab or staging host's event log before a baseline image capture or disk-full troubleshooting.

---

## `SOC-006` — Obfuscated or Encoded PowerShell Execution

- **MITRE Technique:** `T1059.001` — PowerShell (Execution)
- **Operational Rationale:** Attackers routinely use `-EncodedCommand` (`-enc`), hidden windows (`-w hidden`), and `Invoke-Expression` / `Net.WebClient` download cradles to execute in-memory payloads while evading basic command-line logging.
- **Triggering Log Line:**
  ```json
  {"timestamp": "2026-11-16T09:08:00Z", "host": "WS-05", "event_id": 4688, "user": "bob", "source_ip": "10.0.0.5", "command_line": "powershell.exe -enc SQBFAFgA"}
  ```
- **Benign False-Positive Case:** Endpoint management tools (such as SCCM/MECM, Intune, or Ansible WinRM modules) that legitimately pass Base64-encoded PowerShell scripts via `-EncodedCommand` to avoid shell escaping issues.

---

## `SOC-007` — Suspicious Linux Privilege Escalation via Sudo

- **MITRE Technique:** `T1548.003` — Sudo and Sudo Caching (Privilege Escalation)
- **Operational Rationale:** Monitoring `sudo` commands that modify privileged groups (`usermod -aG sudo`), set SUID bits (`chmod +s`), read `/etc/shadow`, edit `sudoers`, or spawn reverse shells (`nc -e`, `bash -i`) catches post-exploitation privilege escalation and persistence on Linux hosts.
- **Triggering Log Line:**
  ```text
  Nov 16 09:16:02 web-01 sudo[15]: bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/sbin/usermod -aG sudo backdoor
  ```
- **Benign False-Positive Case:** A systems administrator running `sudo visudo` during routine host hardening or an Ansible provisioning playbook running `usermod -aG sudo deploy` on a newly built server.

---

## `SOC-008` — Password Spraying Across Multiple Accounts

- **MITRE Technique:** `T1110.003` — Password Spraying (Credential Access)
- **Operational Rationale:** Rather than hammering one account (which triggers account lockout), attackers try a few common passwords across many usernames. Tracking distinct failed usernames per source IP catches horizontal credential attacks that stay below per-account thresholds.
- **Triggering Log Line (3+ distinct usernames from one IP):**
  ```text
  Dec 10 07:27:52 LabSZ sshd[24235]: Failed password for root from 112.95.230.3 port 45378 ssh2
  Dec 10 07:28:05 LabSZ sshd[24245]: Failed password for invalid user pgadmin from 112.95.230.3 port 54087 ssh2
  Dec 10 07:28:28 LabSZ sshd[24265]: Failed password for invalid user utsims from 112.95.230.3 port 41506 ssh2
  ```
- **Benign False-Positive Case:** Multiple employees behind a single corporate NAT gateway mistyping their own passwords over the course of a day. *(Parser note: `parse_auth_log_lines()` in `src/detector.py` skips `pam_unix` authentication failure lines that lack a `user=` field rather than attributing them to a synthetic `"unknown"` account, because OpenSSH logs the real username on the paired `Invalid user` / `Failed password` lines.)*

---

## `SOC-009` — Web Application Exploit Attempt

- **MITRE Technique:** `T1190` — Exploit Public-Facing Application (Initial Access)
- **Operational Rationale:** Detecting SQL injection (`UNION SELECT`, `' OR 1=1`), path traversal (`../`), JNDI/Log4Shell (`${jndi:`), and XSS (`<script>`) patterns in HTTP request URIs identifies active exploitation against internet-facing web applications.
- **Triggering Log Line:**
  ```text
  9.9.9.9 - - [16/Nov/2026:10:18:22 +0000] "GET /products?id=1%27%20or%201=1 HTTP/1.1" 500 1204 "-" "sqlmap/1.7"
  ```
- **Benign False-Positive Case:** An authorized vulnerability scanner or bug-bounty researcher testing staging endpoints, or a search query URL containing literal words like `select` or `script` in a technical documentation site.

---

## `SOC-010` — Automated Web Reconnaissance Scanner

- **MITRE Technique:** `T1595.003` — Wordlist Scanning (Reconnaissance)
- **Operational Rationale:** Requests carrying default User-Agent strings from offensive tools (`sqlmap`, `nikto`, `gobuster`, `dirbuster`, `nmap`, `wfuzz`, `nuclei`) indicate active automated enumeration or vulnerability probing against web infrastructure.
- **Triggering Log Line:**
  ```text
  9.9.9.9 - - [16/Nov/2026:10:18:22 +0000] "GET /admin HTTP/1.1" 404 512 "-" "Nikto/2.1.6"
  ```
- **Benign False-Positive Case:** An internal security team running scheduled authorized Nuclei or Nikto scans from an internal scanner IP that is not excluded by an allowlist.

---

## Evaluation Classification Criteria (`scripts/evaluate.py`)

`classify_alert()` grades every fired alert as `TP`, `FP`, or `UNMEASURED` without falling back to an automatic `True`. Where grading differs from the detection trigger:

| Rule ID | `TP` Criterion | `FP` Criterion | `UNMEASURED` Criterion |
| :--- | :--- | :--- | :--- |
| `SOC-001` | Named account targeted from non-loopback source | `user == "unknown"` (synthetic PAM fallback) or loopback IP | — |
| `SOC-002` | Named account succeeded after failures from non-loopback source | `user == "unknown"` or loopback IP | — |
| `SOC-003` | — | Known provisioning/system actor (`SYSTEM`, `svc_provisioning`, `ansible`) | Raw Event `4720` without change-ticket / onboarding context |
| `SOC-004` | Privileged group addition from external public IP | Known PIM/provisioning actor (`SYSTEM`, `pim_svc`) | Internal group change without PIM/change-window context |
| `SOC-005` | Event `1102` cleared by interactive/named user | Cleared by `SYSTEM` or `LOCAL SERVICE` | Missing/unidentifiable actor |
| `SOC-006` | High-confidence cradle (`DownloadString`, `Net.WebClient`, `IEX`, `-w hidden`) by non-automation user | Known management account (`SYSTEM`, `sccm`, `intune`, `ansible`) | Bare `-enc` flag without decoded payload or parent process |
| `SOC-007` | Explicit escalation/persistence/shell primitive (`usermod -aG sudo`, `chmod +s`, `/etc/shadow`, `nc -e`, `bash -i`) | Routine `visudo` by automation account (`ansible`, `puppet`, `chef`) | Other sudo events without change-ticket context |
| `SOC-008` | `>= 3` distinct real accounts (excluding `"unknown"`) | `< 3` real accounts after stripping `"unknown"` | — |
| `SOC-009` | Explicit exploit payload (`UNION SELECT`, `OR 1=1`, `../`, `${jndi:`, `<script`) from non-loopback IP | Loopback source IP | Missing payload confirmation in evidence |
| `SOC-010` | Offensive scanner User-Agent from external public IP | Loopback or RFC1918 private source IP | Missing/non-IP source |
