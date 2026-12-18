# SOC Log Sentinel

Zero-dependency Python 3 log-analysis and triage tool that parses Windows Security JSON/CSV, Linux `auth.log`/syslog, and HTTP access logs against ten MITRE ATT&CK rules (`SOC-001`..`SOC-010`) via CLI or a local web console.

[![CI](https://github.com/mukapo/soc-log-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/mukapo/soc-log-sentinel/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Stdlib%20Only-emerald)
![License: MIT](https://img.shields.io/badge/License-MIT-indigo)

---

## What It Detects

Ten static and count-based rules implemented in [`src/detector.py`](src/detector.py). See [`docs/DETECTIONS.md`](docs/DETECTIONS.md) for per-rule rationale, triggering log lines, and false-positive cases.

| Rule ID | Telemetry Layer | Detection | MITRE ATT&CK | Severity |
| :--- | :--- | :--- | :--- | :--- |
| `SOC-001` | Windows / Linux | Brute Force / Password Guessing (`4625` / SSH) | `T1110.001` | `MEDIUM` |
| `SOC-002` | Windows / Linux | Post-Brute-Force Compromise (`4625` -> `4624` / SSH) | `T1078` | `CRITICAL` |
| `SOC-003` | Windows Security | Unauthorized Local Account Creation (`4720`) | `T1136` | `HIGH` |
| `SOC-004` | Windows Security | Privileged Group Escalation (`4732` Administrators) | `T1098` | `CRITICAL` |
| `SOC-005` | Windows Security | Security Audit Log Cleared (`1102`) | `T1070.001` | `CRITICAL` |
| `SOC-006` | Windows Process | Obfuscated / Encoded PowerShell (`-enc`, `IEX`, `DownloadString`) | `T1059.001` | `HIGH` |
| `SOC-007` | Linux `auth.log` | Suspicious Sudo Escalation (`usermod -aG sudo`, `chmod +s`, `/etc/shadow`) | `T1548.003` | `CRITICAL` |
| `SOC-008` | Windows / Linux | Password Spraying Across Multiple Accounts (`>= 3` users per IP) | `T1110.003` | `HIGH` |
| `SOC-009` | HTTP Access Logs | Web Exploit Patterns (SQLi, XSS, Path Traversal, Log4j/JNDI) | `T1190` | `CRITICAL` |
| `SOC-010` | HTTP Access Logs | Automated Web Scanner User-Agents (`sqlmap`, `Nikto`, `Gobuster`, `Nuclei`) | `T1595.003` | `HIGH` |

---

## Screenshots

### Web Console — Incident Triage Queue (`OpenSSH_2k.log`)
![Web Console Alert List](docs/screenshots/web-console-alerts.png)

### Web Console — Investigation Drawer (IP/rDNS Enrichment & Persistent Triage)
![Web Console Alert Detail](docs/screenshots/web-console-detail.png)

### CLI Execution (`OpenSSH_2k.log`)
![CLI Run Output](docs/screenshots/cli-run.png)

---

## Run It in Two Minutes

Requires **Python 3.9+** and **zero third-party packages**.

```bash
# 1. Verify CLI help and run unit tests
python3 src/detector.py --help
python3 -m unittest discover -s tests -v

# 2. Fetch real public Loghub datasets into datasets/raw/ (git-ignored)
python3 scripts/fetch_datasets.py --dataset loghub-openssh

# 3. Run the detector over the public OpenSSH log (writes JSON + HTML reports)
python3 src/detector.py --input datasets/raw/OpenSSH_2k.log --out-dir output/sample_run

# 4. Reproduce the per-rule precision evaluation report
python3 scripts/evaluate.py --dataset loghub-openssh --threshold 4

# 5. Launch the local web triage console at http://127.0.0.1:8080
python3 src/web_app.py
```

Bundled synthetic multi-layer fixtures are also available for quick offline checks:

```bash
python3 src/detector.py --input data/sample_security_events.json --out-dir output
python3 src/detector.py --input data/sample_linux_auth.log --out-dir output
python3 src/detector.py --input data/sample_web_access.log --out-dir output
```

---

## Evaluation Results

All figures below are generated directly by [`scripts/evaluate.py`](scripts/evaluate.py) over real public datasets from [logpai/loghub](https://github.com/logpai/loghub) (MIT licence). See [`datasets/README.md`](datasets/README.md) for sources and [`reports/sample-run.md`](reports/sample-run.md) for a full 48-alert run with verbatim triggering log lines.

### Primary Run: `loghub-openssh` (`OpenSSH_2k.log` — 2,000 raw lines, 1,125 normalized events)

Reproduce with: `python3 scripts/evaluate.py --dataset loghub-openssh --threshold 4`  
Full report: [`reports/evaluation-loghub-openssh.md`](reports/evaluation-loghub-openssh.md)

| Rule ID | MITRE | Alerts Fired | Confirmed TP | False Positives | Precision |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `SOC-001` | `T1110.001` | 36 | 30 | 6 | 83.3% |
| `SOC-002` | `T1078` | 0 | 0 | 0 | N/A |
| `SOC-003` .. `SOC-007` | Windows / Sudo | 0 | 0 | 0 | N/A |
| `SOC-008` | `T1110.003` | 12 | 9 | 3 | 75.0% |
| `SOC-009` .. `SOC-010` | HTTP Access | 0 | 0 | 0 | N/A |
| **Total** | — | **48** | **39** | **9** | **81.2%** |

### Secondary Run: `loghub-linux` (`Linux_2k.log` — 2,000 raw lines, 489 normalized events)

Reproduce with: `python3 scripts/evaluate.py --dataset loghub-linux --threshold 4`  
Full report: [`reports/evaluation-loghub-linux.md`](reports/evaluation-loghub-linux.md)

- `SOC-001`: **42** alerts fired (**28 TP / 14 FP — 66.7% precision**). All other rules: `0` alerts (`N/A`).

**Why false positives occurred:** OpenSSH emits paired `pam_unix(sshd:auth): authentication failure` lines (with no `user=` field) alongside `Failed password for invalid user <name>`. The current parser normalizes username-less PAM lines to `user="unknown"`, creating synthetic `SOC-001` alerts for `unknown` and inflating distinct-user counts in `SOC-008`.

---

## What This Does Not Do

- **No correlation time windows or stateful detection:** `SOC-003`..`SOC-007`, `SOC-009`, and `SOC-010` are single-event regex/field matches. `SOC-001`, `SOC-002`, and `SOC-008` aggregate counts across the entire input file without a sliding time window (e.g., failures 4 hours apart still accumulate).
- **No live log ingestion pipeline:** There is no syslog listener, Windows Event Forwarding collector, or streaming agent. It operates on static files (or on-demand macOS `/usr/bin/log` snapshots).
- **No alert suppression, allowlisting, or deduplication:** Authorized scanners, IT automation accounts, and repeat alerts across consecutive runs are not suppressed.
- **No coverage beyond the ten rules:** Attacks outside `SOC-001`..`SOC-010` (such as lateral movement via SMB/WMI, DNS tunneling, or kernel exploits) are not detected.
- **No authentication on the web console:** `src/web_app.py` binds to `127.0.0.1:8080` with no login, RBAC, or TLS and must not be exposed directly to untrusted networks.

---

## Documentation & Licence

- [Per-Rule Detection Rationale & False-Positive Cases](docs/DETECTIONS.md)
- [Architecture & Normalization Pipeline](docs/ARCHITECTURE.md)
- [Public Datasets & Licences](datasets/README.md)
- [Background Context Notes](docs/MARKET.md)

Released under the [MIT Licence](LICENSE).
