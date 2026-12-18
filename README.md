# SOC Log Sentinel

Zero-dependency Python 3 log-analysis and triage tool that parses Windows Security JSON/CSV, Linux `auth.log`/syslog, and HTTP access logs against ten MITRE ATT&CK rules (`SOC-001`..`SOC-010`) via CLI or a local web console.

[![CI](https://github.com/mukapo/soc-log-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/mukapo/soc-log-sentinel/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Stdlib%20Only-emerald)
![License: MIT](https://img.shields.io/badge/License-MIT-indigo)

---

## What It Detects

Ten static and count-based rules implemented in [`src/detector.py`](src/detector.py). See [`docs/DETECTIONS.md`](docs/DETECTIONS.md) for per-rule rationale, triggering log lines, benign false-positive cases, and evaluation grading criteria.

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

### Triage Queue Above the Fold (1440×900, `OpenSSH_2k.log`)
![Web Console Triage Queue](docs/screenshots/web-console-queue.png)

### Side-by-Side Investigation Panel (6-Section Analyst Bench)
![Web Console Investigation Panel](docs/screenshots/web-console-investigation.png)

### Investigation Panel — Verdict & Next Action
![Web Console Verdict and Next Action](docs/screenshots/web-console-verdict.png)

### Keyboard Shortcut Sheet (`?`)
![Web Console Keyboard Shortcuts](docs/screenshots/web-console-shortcuts.png)

### Honest Empty State (`Apache_2k.log`)
![Web Console Empty State](docs/screenshots/web-console-empty.png)

### CLI Execution (`OpenSSH_2k.log`)
![CLI Run Output](docs/screenshots/cli-run.png)

---

## Run It in Two Minutes

Requires **Python 3.9+** and **zero third-party packages**.

```bash
# 1. Verify CLI help and run the 14-test offline unit suite
python3 src/detector.py --help
python3 -m unittest discover -s tests -v

# 2. Fetch all four public Loghub datasets into datasets/raw/ (git-ignored)
python3 scripts/fetch_datasets.py --dataset all

# 3. Run the detector over OpenSSH_2k.log (writes JSON + HTML reports)
python3 src/detector.py --input datasets/raw/OpenSSH_2k.log --out-dir output/sample_run

# 4. Reproduce all four evaluation reports
python3 scripts/evaluate.py --dataset loghub-openssh --threshold 4
python3 scripts/evaluate.py --dataset loghub-linux --threshold 4
python3 scripts/evaluate.py --dataset loghub-windows --threshold 4
python3 scripts/evaluate.py --dataset loghub-apache --threshold 4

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

All figures below are generated directly by [`scripts/evaluate.py`](scripts/evaluate.py) over six public datasets (`logpai/loghub`, `OTRF/Security-Datasets` Mordor, and `CSIC 2010`). Every alert is graded as `TP`, `FP`, or `UNMEASURED`; precision is computed strictly over `TP + FP` (unmeasured rules are excluded from the denominator). Across all public datasets combined, **4 of 10 rules fire on real telemetry** (`SOC-001`, `SOC-005`, `SOC-006`, `SOC-008`), of which **3 of 10 have measured TP/FP precision** (`SOC-001`, `SOC-006`, `SOC-008`) and **1 (`SOC-005`) is `UNMEASURED`**. See [`datasets/README.md`](datasets/README.md) for sources and licences.

### Dataset Runs Summary

| Dataset | Command | Raw Lines | Normalized Events | Measured Rules | Measured Alerts (TP / FP / Unm.) | Precision | Report |
| :--- | :--- | ---: | ---: | :---: | :---: | ---: | :--- |
| `loghub-openssh` | `python3 scripts/evaluate.py --dataset loghub-openssh --threshold 4` | 2,000 | 1,015 | 2 of 10 | 39 (39 TP / 0 FP / 0 Unm.) | 100.0% | [`evaluation-loghub-openssh.md`](reports/evaluation-loghub-openssh.md) |
| `loghub-linux` | `python3 scripts/evaluate.py --dataset loghub-linux --threshold 4` | 2,000 | 372 | 1 of 10 | 28 (28 TP / 0 FP / 0 Unm.) | 100.0% | [`evaluation-loghub-linux.md`](reports/evaluation-loghub-linux.md) |
| `mordor-security` | `python3 scripts/evaluate.py --dataset mordor-security --threshold 4` | 777,701 | 59,823 | 1 of 10 | 6 (2 TP / 4 FP / 3 Unm.) | 33.3% | [`evaluation-mordor-security.md`](reports/evaluation-mordor-security.md) |
| `csic-2010-web` | `python3 scripts/evaluate.py --dataset csic-2010-web --threshold 4` | 2,000 | 2,000 | 0 of 10 | 0 (0 TP / 0 FP / 0 Unm.) | N/A | [`evaluation-csic-2010-web.md`](reports/evaluation-csic-2010-web.md) |
| `loghub-windows` | `python3 scripts/evaluate.py --dataset loghub-windows --threshold 4` | 2,000 | 0 | 0 of 10 | 0 (0 TP / 0 FP / 0 Unm.) | N/A | [`evaluation-loghub-windows.md`](reports/evaluation-loghub-windows.md) |
| `loghub-apache` | `python3 scripts/evaluate.py --dataset loghub-apache --threshold 4` | 2,000 | 0 | 0 of 10 | 0 (0 TP / 0 FP / 0 Unm.) | N/A | [`evaluation-loghub-apache.md`](reports/evaluation-loghub-apache.md) |

### Per-Rule Coverage & Precision Across All Ten Rules

| Rule ID | Measuring Dataset | Alerts Fired | TP / FP / Unmeasured | Precision | Status / Note |
| :--- | :--- | ---: | :---: | ---: | :--- |
| `SOC-001` | `loghub-openssh` (`loghub-linux`) | 30 (28) | 30 / 0 / 0 (28 / 0 / 0) | 100.0% | Measured on both Linux/SSH datasets |
| `SOC-002` | `loghub-openssh`, `loghub-linux` | 0 | 0 / 0 / 0 | N/A | SSH telemetry present; 0 post-brute-force logins occurred |
| `SOC-003` | `mordor-security` (needs `4720` run) | 0 | 0 / 0 / 0 | 0 alerts (gap) | Empire Schtasks + BITSAdmin run did not trigger Event ID `4720` |
| `SOC-004` | `mordor-security` (needs `4732` run) | 0 | 0 / 0 / 0 | 0 alerts (gap) | Empire Schtasks + BITSAdmin run did not trigger Event ID `4732` |
| `SOC-005` | `mordor-security` (`OTRF/Security-Datasets`) | 1 | 0 / 0 / 1 | N/A (1 Unm.) | Event ID `1102` fired; classified `UNMEASURED` (actor absent in raw event) |
| `SOC-006` | `mordor-security` (`OTRF/Security-Datasets`) | 8 | 2 / 4 / 2 | 33.3% | Measured on real Mordor Windows telemetry (4 `SYSTEM` FPs, 2 bare `-enc` Unm.) |
| `SOC-007` | `loghub-linux` (needs `sudo` auth.log) | 0 | 0 / 0 / 0 | N/A | `Linux_2k.log` contains no `sudo` commands |
| `SOC-008` | `loghub-openssh` | 9 | 9 / 0 / 0 | 100.0% | Measured on `OpenSSH_2k.log` (`0` fired on `Linux_2k.log`) |
| `SOC-009` | `csic-2010-web` (`CSIC 2010`) | 0 | 0 / 0 / 0 | 0 alerts (gap) | Detection gap: CSIC 2010 payloads are URL-encoded (`%3CSCRipt%3E`) and `SOC-009` does not URL-decode URIs |
| `SOC-010` | `csic-2010-web` / `loghub-apache` | 0 | 0 / 0 / 0 | 0 alerts (gap) | `CSIC 2010` uses browser UAs; `Apache_2k.log` is `error_log` (`mod_jk`) |

### Parser Fix Impact (`loghub-openssh`)

Before commit `7905e67` (`fix PAM unknown-user attribution in parser`), username-less `pam_unix(sshd:auth)` lines were normalized to `user="unknown"`, generating 9 false positives on `OpenSSH_2k.log` (6 `SOC-001`, 3 `SOC-008`; baseline precision **81.2%** across 48 alerts in commit `da4d969`). Skipping username-less PAM lines reduced `loghub-openssh` to **39 alerts (39 TP / 0 FP, 100.0% precision, -9 FP, +18.8 pp)** and `loghub-linux` from **42 alerts (28 TP / 14 FP, 66.7%)** to **28 alerts (28 TP / 0 FP, 100.0%, -14 FP, +33.3 pp)** with zero true positives lost. Full before/after table is in [`reports/evaluation-loghub-openssh.md`](reports/evaluation-loghub-openssh.md) and a raw sample run is in [`reports/sample-run.md`](reports/sample-run.md).

---

## What This Does Not Do

- **URL-encoded web exploit evasion (`SOC-009` detection gap):** On `csic-2010-web` (2,000 labelled anomalous HTTP requests), `SOC-009` fired `0` alerts because CSIC 2010 payloads are URL-encoded (`%3CSCRipt%3E`, `%27%3B+DROP+`) and `src/detector.py` runs regexes against raw, un-decoded URIs.
- **Unmeasured rules on current public runs (`SOC-002`, `SOC-003`, `SOC-004`, `SOC-007`, `SOC-010`):** The current OTRF Mordor run exercises `SOC-005` (`1102`) and `SOC-006` (PowerShell) but does not include `4720`/`4732` account/group attacks; `CSIC 2010` uses browser User-Agents rather than offensive scanner UAs (`SOC-010`). These rules remain covered by unit tests and synthetic fixtures only until additional public runs are added.
- **No correlation time windows or stateful detection:** `SOC-003`..`SOC-007`, `SOC-009`, and `SOC-010` are single-event regex/field matches. `SOC-001`, `SOC-002`, and `SOC-008` aggregate counts across the entire input file without a sliding time window.
- **No live log ingestion pipeline:** There is no syslog listener, Windows Event Forwarding collector, or streaming agent. It operates on static files (or on-demand macOS `/usr/bin/log` snapshots).
- **No alert suppression, allowlisting, or deduplication:** Authorized scanners, IT automation accounts, and repeat alerts across consecutive runs are not suppressed.
- **No coverage beyond the ten rules:** Attacks outside `SOC-001`..`SOC-010` (such as lateral movement via SMB/WMI, DNS tunneling, or kernel exploits) are not detected.
- **No authentication on the web console:** `src/web_app.py` binds to `127.0.0.1:8080` with no login, RBAC, or TLS and must not be exposed directly to untrusted networks.

---

## Verification

Manual and automated checks run before committing:
- Automated unit test suite (`python3 -m unittest discover -s tests -v`): 20 tests passing offline (detector, evaluation harness, dataset fetcher, screenshot consistency, web console constraints).
- Manual screenshot audit: no committed screenshot in `docs/screenshots/` shows the user `unknown` (`cli-run.png` shows 39 alerts / 1,015 events; `web-console-queue.png` and `web-console-investigation.png` have no clipped timestamps or ellipses at 1440×900).

## Documentation & Licence

- [Per-Rule Detection Rationale & Classification Criteria](docs/DETECTIONS.md)
- [Architecture & Normalization Pipeline](docs/ARCHITECTURE.md)
- [Public Datasets & Licences](datasets/README.md)
- [Background Context Notes](docs/MARKET.md)

Released under the [MIT Licence](LICENSE).
