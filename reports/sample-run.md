# Sample Detection Run — `OpenSSH_2k.log` (Loghub)

## Command & Input Size

```bash
python3 scripts/fetch_datasets.py --dataset loghub-openssh
python3 src/detector.py --input datasets/raw/OpenSSH_2k.log --out-dir output/sample_run --threshold 4
```

- **Input file:** `datasets/raw/OpenSSH_2k.log` (Loghub `logpai/loghub`, MIT licence)
- **Raw file size:** 2,000 lines (225,216 bytes)
- **Normalized events parsed:** 1,125
- **Alerts triggered:** 48 (12 `HIGH`, 36 `MEDIUM`, 0 `CRITICAL`)
- **Computed posture:** `CRITICAL (100/100)`

## Alert List (48 Alerts)

| # | Rule ID | Severity | MITRE Technique | Source IP / Host | Account(s) |
| ---: | :--- | :--- | :--- | :--- | :--- |
| 1 | `SOC-008` | `HIGH` | `T1110.003 - Password Spraying` | `112.95.230.3` | `pgadmin, root, unknown, utsims` |
| 2 | `SOC-008` | `HIGH` | `T1110.003 - Password Spraying` | `195.154.37.122` | `support, unknown, uucp` |
| 3 | `SOC-008` | `HIGH` | `T1110.003 - Password Spraying` | `5.188.10.180` | `0, 0101, 1234, admin, default, ftp, guest, unknown` |
| 4 | `SOC-008` | `HIGH` | `T1110.003 - Password Spraying` | `103.207.39.212` | `admin, support, unknown, uucp` |
| 5 | `SOC-008` | `HIGH` | `T1110.003 - Password Spraying` | `185.190.58.151` | `0, 123, admin, api, unknown` |
| 6 | `SOC-008` | `HIGH` | `T1110.003 - Password Spraying` | `103.207.39.16` | `admin, support, unknown, uucp` |
| 7 | `SOC-008` | `HIGH` | `T1110.003 - Password Spraying` | `187.141.143.180` | `29 distinct accounts (abc..www)` |
| 8 | `SOC-008` | `HIGH` | `T1110.003 - Password Spraying` | `104.192.3.34` | `FILTER, root, unknown` |
| 9 | `SOC-008` | `HIGH` | `T1110.003 - Password Spraying` | `52.80.34.196` | `matlab, test, test9` |
| 10 | `SOC-008` | `HIGH` | `T1110.003 - Password Spraying` | `202.100.179.208` | `chen, cheng, unknown` |
| 11 | `SOC-008` | `HIGH` | `T1110.003 - Password Spraying` | `183.62.140.253` | `11 distinct accounts (123..zhangyan)` |
| 12 | `SOC-008` | `HIGH` | `T1110.003 - Password Spraying` | `103.99.0.122` | `20 distinct accounts (1234..uucp)` |
| 13 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `173.234.31.186` | `webmaster` (4 attempts) |
| 14 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `112.95.230.3` | `root` (48 attempts) |
| 15 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `123.235.32.19` | `root` (14 attempts) |
| 16 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `5.188.10.180` | `admin` (15 attempts) |
| 17 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `5.188.10.180` | `unknown` (8 attempts — FP) |
| 18 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `185.190.58.151` | `admin` (19 attempts) |
| 19 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `103.99.0.122` | `ftpuser` (4 attempts) |
| 20 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `185.190.58.151` | `unknown` (6 attempts — FP) |
| 21 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `187.141.143.180` | `root` (92 attempts) |
| 22 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `187.141.143.180` | `deploy` (4 attempts) |
| 23 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `187.141.143.180` | `oracle` (8 attempts) |
| 24 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `187.141.143.180` | `mysql` (4 attempts) |
| 25 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `187.141.143.180` | `git` (4 attempts) |
| 26 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `187.141.143.180` | `magnos` (4 attempts) |
| 27 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `187.141.143.180` | `unknown` (29 attempts — FP) |
| 28 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `60.2.12.12` | `root` (10 attempts) |
| 29 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `119.4.203.64` | `admin` (7 attempts) |
| 30 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `ec2-52-80-34-196.cn-north-1.compute.amazonaws.com.cn` | `unknown` (5 attempts — FP) |
| 31 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `52.80.34.196` | `matlab` (6 attempts) |
| 32 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `183.136.162.51` | `inspur` (4 attempts) |
| 33 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `183.62.140.253` | `oracle` (4 attempts) |
| 34 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `183.62.140.253` | `unknown` (9 attempts — FP) |
| 35 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `103.99.0.122` | `support` (4 attempts) |
| 36 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `103.99.0.122` | `1234` (4 attempts) |
| 37 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `103.99.0.122` | `root` (12 attempts) |
| 38 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `103.99.0.122` | `anonymous` (4 attempts) |
| 39 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `103.99.0.122` | `ubnt` (4 attempts) |
| 40 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `103.99.0.122` | `uucp` (4 attempts) |
| 41 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `103.99.0.122` | `sshd` (4 attempts) |
| 42 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `103.99.0.122` | `admin` (20 attempts) |
| 43 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `103.99.0.122` | `cisco` (4 attempts) |
| 44 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `103.99.0.122` | `test` (4 attempts) |
| 45 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `103.99.0.122` | `guest` (4 attempts) |
| 46 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `103.99.0.122` | `unknown` (35 attempts — FP) |
| 47 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `183.62.140.253` | `root` (553 attempts) |
| 48 | `SOC-001` | `MEDIUM` | `T1110.001 - Password Guessing` | `103.99.0.122` | `user` (8 attempts) |

## Top 3 Alert Details & Triggering Log Lines

### Alert 1 — `SOC-008` (`HIGH`) — `112.95.230.3` (True Positive)

- **MITRE ATT&CK:** `Credential Access` / `T1110.003 - Password Spraying`
- **Host / Timestamp:** `LabSZ` at `Dec 10 07:28:51`
- **Evidence:** `Source IP 112.95.230.3 probed 4 distinct accounts (pgadmin, root, unknown, utsims) on LabSZ.`
- **Verdict:** True Positive (3 real distinct accounts — `root`, `pgadmin`, `utsims` — probed within 36 seconds).
- **Triggering log lines (excerpt from `OpenSSH_2k.log`):**

```text
Dec 10 07:27:52 LabSZ sshd[24235]: Failed password for root from 112.95.230.3 port 45378 ssh2
Dec 10 07:28:03 LabSZ sshd[24245]: Invalid user pgadmin from 112.95.230.3
Dec 10 07:28:05 LabSZ sshd[24245]: Failed password for invalid user pgadmin from 112.95.230.3 port 54087 ssh2
Dec 10 07:28:25 LabSZ sshd[24265]: Invalid user utsims from 112.95.230.3
Dec 10 07:28:28 LabSZ sshd[24265]: Failed password for invalid user utsims from 112.95.230.3 port 41506 ssh2
```

### Alert 2 — `SOC-008` (`HIGH`) — `195.154.37.122` (False Positive)

- **MITRE ATT&CK:** `Credential Access` / `T1110.003 - Password Spraying`
- **Host / Timestamp:** `LabSZ` at `Dec 10 07:51:20`
- **Evidence:** `Source IP 195.154.37.122 probed 3 distinct accounts (support, unknown, uucp) on LabSZ.`
- **Verdict:** False Positive under the `>= 3` rule threshold. Only 2 real usernames (`support`, `uucp`) were probed; the username-less `pam_unix(sshd:auth)` line added the synthetic `unknown` placeholder.
- **Triggering log lines (verbatim from `OpenSSH_2k.log`):**

```text
Dec 10 07:51:12 LabSZ sshd[24324]: Invalid user support from 195.154.37.122
Dec 10 07:51:12 LabSZ sshd[24324]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=195.154.37.122
Dec 10 07:51:15 LabSZ sshd[24324]: Failed password for invalid user support from 195.154.37.122 port 56539 ssh2
Dec 10 07:51:18 LabSZ sshd[24326]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=195.154.37.122  user=uucp
Dec 10 07:51:20 LabSZ sshd[24326]: Failed password for uucp from 195.154.37.122 port 59266 ssh2
```

### Alert 3 — `SOC-008` (`HIGH`) — `5.188.10.180` (True Positive)

- **MITRE ATT&CK:** `Credential Access` / `T1110.003 - Password Spraying`
- **Host / Timestamp:** `LabSZ` at `Dec 10 08:26:24`
- **Evidence:** `Source IP 5.188.10.180 probed 8 distinct accounts (0, 0101, 1234, admin, default, ftp, guest, unknown) on LabSZ.`
- **Verdict:** True Positive (7 real distinct default/IoT usernames probed in rapid succession).
- **Triggering log lines (excerpt from `OpenSSH_2k.log`):**

```text
Dec 10 08:24:32 LabSZ sshd[24361]: Invalid user  0101 from 5.188.10.180
Dec 10 08:24:35 LabSZ sshd[24361]: Failed password for invalid user  0101 from 5.188.10.180 port 36279 ssh2
Dec 10 08:24:40 LabSZ sshd[24363]: Invalid user 0 from 5.188.10.180
Dec 10 08:24:45 LabSZ sshd[24363]: Failed password for invalid user 0 from 5.188.10.180 port 49811 ssh2
Dec 10 08:24:50 LabSZ sshd[24365]: Invalid user 1234 from 5.188.10.180
```
