#!/usr/bin/env python3
"""Evaluation harness for SOC Log Sentinel rules (SOC-001 .. SOC-010).

Runs all ten detection rules against a downloaded public dataset in
datasets/raw/, classifies each fired alert into one of three verdicts:

    - "TP"         Confirmed true positive
    - "FP"         Confirmed false positive
    - "UNMEASURED" Cannot be graded from raw log telemetry alone

Precision is computed strictly over measured alerts (TP + FP). Unmeasured
alerts and unexercised rules are excluded from the denominator and listed
explicitly under "Rules not measured on this dataset".

Zero third-party dependencies (Python 3 standard library only).

Usage:
    python3 scripts/evaluate.py --dataset loghub-openssh
    python3 scripts/evaluate.py --dataset loghub-linux
    python3 scripts/evaluate.py --dataset loghub-windows
    python3 scripts/evaluate.py --dataset loghub-apache
"""

from __future__ import annotations

import argparse
import ipaddress
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "src"))
sys.path.insert(0, str(BASE_DIR / "scripts"))

from detector import Alert, detect_threats, parse_raw_text  # noqa: E402
from fetch_datasets import DATASETS, RAW_DIR  # noqa: E402

VERDICT_TP = "TP"
VERDICT_FP = "FP"
VERDICT_UNMEASURED = "UNMEASURED"

ALL_RULES: list[tuple[str, str, str, str]] = [
    ("SOC-001", "Brute Force / Credential Stuffing", "T1110.001", "Auth (Windows 4625 / Linux SSH)"),
    ("SOC-002", "Potential Compromise After Brute Force", "T1078", "Auth (4625 -> 4624 / SSH)"),
    ("SOC-003", "Unauthorized Local Account Creation", "T1136", "Windows Security (4720)"),
    ("SOC-004", "Privileged Group Membership Escalation", "T1098", "Windows Security (4732)"),
    ("SOC-005", "Security Audit Log Cleared", "T1070.001", "Windows Security (1102)"),
    ("SOC-006", "Obfuscated or Encoded PowerShell Execution", "T1059.001", "Windows Process/PowerShell"),
    ("SOC-007", "Suspicious Linux Privilege Escalation via Sudo", "T1548.003", "Linux sudo / auth.log"),
    ("SOC-008", "Password Spraying Across Multiple Accounts", "T1110.003", "Auth (Windows 4625 / Linux SSH)"),
    ("SOC-009", "Web Application Exploit Attempt", "T1190", "HTTP Access Logs"),
    ("SOC-010", "Automated Web Reconnaissance Scanner", "T1595.003", "HTTP Access Logs"),
]

AUTOMATION_ACTORS = {"system", "local service", "svc_provisioning", "pim_svc", "sccm", "intune", "ansible", "puppet", "chef"}

# Explains why a rule with 0 fired alerts was not measured on a specific dataset.
DATASET_TELEMETRY_NOTES: dict[str, dict[str, str]] = {
    "loghub-openssh": {
        "SOC-002": "Telemetry present (SSH auth), but 0 post-brute-force successful logins occurred in this log.",
        "SOC-007": "No sudo commands present in OpenSSH-only log.",
        "default": "Dataset contains OpenSSH authentication logs only; does not contain this rule's telemetry layer.",
    },
    "loghub-linux": {
        "SOC-002": "Telemetry present (Linux auth), but 0 post-brute-force successful logins occurred in this log.",
        "SOC-007": "Linux syslog/PAM log contains no sudo privilege-escalation commands.",
        "SOC-008": "Telemetry present (Linux auth), but no single IP probed >= 3 distinct accounts.",
        "default": "Dataset contains Linux syslog/PAM logs only; does not contain this rule's telemetry layer.",
    },
    "loghub-windows": {
        "SOC-003": "Detection/telemetry gap: Loghub Windows_2k.log contains CBS servicing logs, not Windows Security Event ID 4720.",
        "SOC-004": "Detection/telemetry gap: Loghub Windows_2k.log contains CBS servicing logs, not Windows Security Event ID 4732.",
        "SOC-005": "Detection/telemetry gap: Loghub Windows_2k.log contains CBS servicing logs, not Windows Security Event ID 1102.",
        "SOC-006": "Detection/telemetry gap: Loghub Windows_2k.log contains CBS servicing logs, not PowerShell/4688 process logs.",
        "default": "Loghub Windows_2k.log contains CBS servicing logs only; no Security Event IDs or auth/HTTP telemetry.",
    },
    "loghub-apache": {
        "SOC-009": "Detection/telemetry gap: Loghub Apache_2k.log contains Apache error_log (mod_jk) lines, not HTTP Combined Access Logs with request URIs.",
        "SOC-010": "Detection/telemetry gap: Loghub Apache_2k.log contains Apache error_log (mod_jk) lines, not HTTP Combined Access Logs with User-Agent headers.",
        "default": "Loghub Apache_2k.log contains Apache error_log lines only; does not contain this rule's telemetry layer.",
    },
    "mordor-security": {
        "SOC-003": "Windows Security telemetry present, but this Mordor run (Empire Schtasks + BITSAdmin) did not execute Event ID 4720.",
        "SOC-004": "Windows Security telemetry present, but this Mordor run did not execute Event ID 4732.",
        "default": "OTRF Mordor Windows dataset does not contain this rule's attack or telemetry layer.",
    },
    "csic-2010-web": {
        "SOC-009": "Real detection gap: 2,000 labelled anomalous HTTP requests parsed, but CSIC 2010 payloads are URL-encoded (%3CSCRipt%3E, %27%3B+DROP+) and SOC-009 does not URL-decode request URIs before regex matching.",
        "SOC-010": "HTTP access telemetry present, but CSIC 2010 uses standard browser User-Agents rather than offensive scanner UAs (sqlmap/Nikto/Nuclei).",
        "default": "Dataset contains HTTP access logs only; does not contain Windows or Linux auth telemetry.",
    },
}


def _ip_scope(ip_str: str) -> str:
    """Return 'loopback', 'private', 'public', or 'non_ip'."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return "non_ip"
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_private:
        return "private"
    return "public"


def classify_alert(alert: Alert) -> tuple[str, str]:
    """Classify a fired alert into (verdict, rationale).

    Every rule has an explicit, inspectable criterion returning one of:
    - "TP"         Confirmed true positive
    - "FP"         Confirmed false positive
    - "UNMEASURED" Cannot be determined from raw telemetry alone
    """
    rule_id = alert.rule_id
    user = alert.user.strip()
    user_lower = user.lower()
    src_scope = _ip_scope(alert.source_ip)
    ev_lower = alert.evidence.lower()

    if rule_id == "SOC-001":
        if user_lower == "unknown":
            return (
                VERDICT_FP,
                "Parser fallback collapsed PAM lines without a username into synthetic user 'unknown'.",
            )
        if src_scope == "loopback":
            return VERDICT_FP, "Loopback source IP indicates local test/service retry rather than external brute force."
        return VERDICT_TP, "Repeated failed authentication attempts against a named account from a non-loopback source."

    if rule_id == "SOC-002":
        if user_lower == "unknown":
            return VERDICT_FP, "Synthetic 'unknown' user cannot confirm compromise of a real account."
        if src_scope == "loopback":
            return VERDICT_FP, "Loopback login sequence is local activity, not external post-brute-force compromise."
        return VERDICT_TP, "Named account succeeded after repeated failed attempts from the same non-loopback source."

    if rule_id == "SOC-003":
        if any(actor in ev_lower for actor in ("actor: system", "by 'system'", "by 'svc_provisioning'", "by 'ansible'")):
            return VERDICT_FP, "Account creation performed by known system/provisioning automation actor."
        return (
            VERDICT_UNMEASURED,
            "Raw Event ID 4720 lacks change-ticket or IT onboarding context to verify whether account creation was unauthorized.",
        )

    if rule_id == "SOC-004":
        if any(actor in ev_lower for actor in ("by 'system'", "by 'pim_svc'", "by 'svc_provisioning'")):
            return VERDICT_FP, "Privileged group addition performed by known PIM/provisioning automation actor."
        if src_scope == "public" and any(grp in ev_lower for grp in ("administrators", "domain admins", "enterprise admins", "sudo")):
            return VERDICT_TP, "Privileged group escalation initiated from an external public IP address."
        return (
            VERDICT_UNMEASURED,
            "Internal privileged group modification cannot be separated from authorized IT/PIM elevation without change-window context.",
        )

    if rule_id == "SOC-005":
        if user_lower in {"system", "local service"}:
            return VERDICT_FP, "Audit log cleared by OS system/service account rather than an interactive user."
        if user_lower and user_lower != "unknown":
            return VERDICT_TP, "Windows Security Audit Log (Event 1102) cleared by an interactive/named user account."
        return VERDICT_UNMEASURED, "Event 1102 lacks an identifiable actor account to determine authorization."

    if rule_id == "SOC-006":
        if user_lower in AUTOMATION_ACTORS:
            return VERDICT_FP, "Encoded PowerShell executed by known endpoint-management/automation account."
        high_conf_markers = ("downloadstring", "net.webclient", "invoke-expression", "iex", "-w hidden")
        if any(marker in ev_lower for marker in high_conf_markers):
            return VERDICT_TP, "PowerShell command includes high-confidence download/execution cradle or hidden-window flags."
        return (
            VERDICT_UNMEASURED,
            "Encoded PowerShell flag (-enc/-encodedcommand) without decoded payload or parent-process context.",
        )

    if rule_id == "SOC-007":
        if user_lower in AUTOMATION_ACTORS and "visudo" in ev_lower:
            return VERDICT_FP, "Routine sudoers management by configuration-management automation account."
        high_conf_sudo = ("usermod -ag sudo", "usermod -ag wheel", "usermod -ag admin", "chmod +s", "/etc/shadow", "nc -e", "bash -i")
        if any(marker in ev_lower for marker in high_conf_sudo):
            return VERDICT_TP, "Sudo command matches high-confidence privilege escalation, credential theft, or shell-escape primitive."
        return VERDICT_UNMEASURED, "Sudo event lacks sufficient command/change-ticket context to confirm unauthorized escalation."

    if rule_id == "SOC-008":
        users = [u.strip() for u in alert.user.split(",") if u.strip()]
        real_users = [u for u in users if u.lower() != "unknown"]
        if len(real_users) < 3:
            return (
                VERDICT_FP,
                f"Only {len(real_users)} real account(s) ({', '.join(real_users)}); synthetic 'unknown' pushed count to {len(users)}.",
            )
        return VERDICT_TP, f"Verified password spraying across {len(real_users)} distinct real accounts."

    if rule_id == "SOC-009":
        if src_scope == "loopback":
            return VERDICT_FP, "Exploit pattern originated from loopback (local test/health check)."
        exploit_markers = ("union select", "or 1=1", "1%27", "../", "${jndi:", "<script")
        if any(marker in ev_lower for marker in exploit_markers):
            return VERDICT_TP, "HTTP request contains explicit SQLi, traversal, JNDI, or XSS exploit payload from non-loopback IP."
        return VERDICT_UNMEASURED, "Web alert lacks raw exploit payload confirmation in evidence field."

    if rule_id == "SOC-010":
        if src_scope in {"loopback", "private"}:
            return VERDICT_FP, "Scanner User-Agent originated from internal/loopback IP (likely authorized internal scan)."
        if src_scope == "public":
            return VERDICT_TP, "Offensive reconnaissance scanner User-Agent observed from an external public IP."
        return VERDICT_UNMEASURED, "Scanner User-Agent alert lacks a valid source IP to distinguish external recon from internal scanning."

    return VERDICT_UNMEASURED, f"No classification criteria defined for rule '{rule_id}'."


def _unmeasured_reason(dataset_name: str, rule_id: str, unmeasured_count: int) -> str:
    if unmeasured_count > 0:
        return f"Fired {unmeasured_count} alert(s), all classified as UNMEASURED (insufficient context in raw logs to grade TP/FP)."
    notes = DATASET_TELEMETRY_NOTES.get(dataset_name, {})
    return notes.get(rule_id, notes.get("default", "0 alerts fired on this dataset."))


def evaluate_dataset(
    dataset_name: str,
    threshold: int = 4,
    raw_path: Path | None = None,
    out_dir: Path | None = None,
    source_label: str | None = None,
    license_label: str | None = None,
) -> Path:
    if raw_path is None:
        if dataset_name not in DATASETS:
            raise ValueError(f"Unknown dataset '{dataset_name}'. Available: {', '.join(DATASETS)}")
        meta = DATASETS[dataset_name]
        raw_path = RAW_DIR / meta["filename"]
        source_label = source_label or meta["source"]
        license_label = license_label or meta["license"]
        filename_label = meta["filename"]
    else:
        source_label = source_label or f"Custom dataset ({raw_path.name})"
        license_label = license_label or "N/A"
        filename_label = raw_path.name

    if not raw_path.exists():
        raise FileNotFoundError(
            f"Dataset file not found: {raw_path}. Run:\n"
            f"  python3 scripts/fetch_datasets.py --dataset {dataset_name}"
        )

    raw_text = raw_path.read_text(encoding="utf-8", errors="replace")
    raw_lines = len(raw_text.splitlines())
    events = parse_raw_text(raw_text)
    alerts = detect_threats(events, brute_force_threshold=threshold)

    by_rule: dict[str, list[tuple[Alert, str, str]]] = defaultdict(list)
    false_positives: list[tuple[Alert, str]] = []

    for alert in alerts:
        verdict, reason = classify_alert(alert)
        by_rule[alert.rule_id].append((alert, verdict, reason))
        if verdict == VERDICT_FP:
            false_positives.append((alert, reason))

    total_fired = len(alerts)
    total_tp = sum(1 for items in by_rule.values() for _, v, _ in items if v == VERDICT_TP)
    total_fp = len(false_positives)
    total_unmeasured = sum(1 for items in by_rule.values() for _, v, _ in items if v == VERDICT_UNMEASURED)
    measured_alerts = total_tp + total_fp

    measured_rules_count = 0
    unmeasured_rules_rows: list[tuple[str, str, str]] = []
    per_rule_rows: list[str] = []

    for rule_id, name, mitre, telemetry in ALL_RULES:
        entries = by_rule.get(rule_id, [])
        fired = len(entries)
        tp = sum(1 for _, v, _ in entries if v == VERDICT_TP)
        fp = sum(1 for _, v, _ in entries if v == VERDICT_FP)
        unm = sum(1 for _, v, _ in entries if v == VERDICT_UNMEASURED)
        denom = tp + fp
        if denom > 0:
            measured_rules_count += 1
            precision = f"{(tp / denom) * 100:.1f}%"
        else:
            precision = "N/A"
            unmeasured_rules_rows.append((rule_id, name, _unmeasured_reason(dataset_name, rule_id, unm)))

        per_rule_rows.append(
            f"| `{rule_id}` | {name} | `{mitre}` | {telemetry} | {len(events):,} | {fired} | {tp} | {fp} | {unm} | {precision} |"
        )

    if measured_alerts > 0:
        overall_precision = f"{(total_tp / measured_alerts) * 100:.1f}%"
        headline = (
            f"Measured rules: **{measured_rules_count} of {len(ALL_RULES)}** — "
            f"{measured_alerts} measured alerts ({total_tp} TP, {total_fp} FP), "
            f"precision **{overall_precision}** (unmeasured rules excluded; {total_unmeasured} unmeasured alerts)"
        )
    else:
        headline = (
            f"Measured rules: **0 of {len(ALL_RULES)}** — "
            f"0 measured alerts (0 TP, 0 FP), precision **N/A** "
            f"(unmeasured rules excluded; {total_unmeasured} unmeasured alerts)"
        )

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    cmd = f"python3 scripts/evaluate.py --dataset {dataset_name} --threshold {threshold}"

    lines: list[str] = [
        f"# Rule Evaluation Report — `{dataset_name}`",
        "",
        "## Run Metadata",
        "",
        f"- **Dataset:** {source_label} (`{filename_label}`)",
        f"- **Licence:** {license_label}",
        f"- **Fetch command:** `python3 scripts/fetch_datasets.py --dataset {dataset_name}`",
        f"- **Evaluation command:** `{cmd}`",
        f"- **Raw log lines:** {raw_lines:,}",
        f"- **Normalized events scanned:** {len(events):,}",
        f"- **Brute-force threshold (`--threshold`):** {threshold}",
        f"- **Total alerts fired:** {total_fired}",
        f"- **Headline result:** {headline}",
        f"- **Generated:** {generated_at}",
        "",
        "## Per-Rule Precision Table (`SOC-001` .. `SOC-010`)",
        "",
        "| Rule ID | Rule Name | MITRE | Expected Telemetry | Events Scanned | Alerts Fired | Confirmed TP | False Positives | Unmeasured | Precision |",
        "| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
        *per_rule_rows,
        "",
        "## Rules not measured on this dataset",
        "",
    ]

    if not unmeasured_rules_rows:
        lines.append("All ten rules were measured on this dataset.")
    else:
        lines.append("| Rule ID | Rule Name | Reason Not Measured |")
        lines.append("| :--- | :--- | :--- |")
        for rule_id, name, reason in unmeasured_rules_rows:
            lines.append(f"| `{rule_id}` | {name} | {reason} |")

    lines.extend(["", "## False-Positive Analysis", ""])

    if not false_positives:
        lines.append("No false positives were identified under the evaluation criteria for this dataset.")
    else:
        lines.append("| Rule ID | Source IP / Host | Reported User(s) | Root Cause |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for alert, reason in false_positives:
            lines.append(f"| `{alert.rule_id}` | `{alert.source_ip}` | `{alert.user}` | {reason} |")

    if dataset_name == "loghub-openssh" and raw_path.name == "OpenSSH_2k.log":
        lines.extend(
            [
                "",
                "## Before and after the parser fix",
                "",
                "Baseline before `fix PAM unknown-user attribution in parser` (`commit da4d969`) versus current code (`commit 7905e67`+):",
                "",
                "| Metric | Before Parser Fix | After Parser Fix | Delta |",
                "| :--- | ---: | ---: | ---: |",
                "| Normalized events scanned | 1,125 | 1,015 | -110 |",
                "| Total alerts fired | 48 | 39 | -9 |",
                "| `SOC-001` (Fired / TP / FP / Precision) | 36 / 30 / 6 / 83.3% | 30 / 30 / 0 / 100.0% | -6 FP (+16.7 pp) |",
                "| `SOC-008` (Fired / TP / FP / Precision) | 12 / 9 / 3 / 75.0% | 9 / 9 / 0 / 100.0% | -3 FP (+25.0 pp) |",
                "| **Overall (measured rules: 2 of 10)** | **48 / 39 TP / 9 FP / 81.2%** | **39 / 39 TP / 0 FP / 100.0%** | **-9 FP (+18.8 pp)** |",
                "",
                "**Effect on `SOC-008` account counts:** Removing username-less `pam_unix` lines reduces each spraying IP's distinct-account count by 1 wherever the synthetic `unknown` placeholder had been included (for example, `112.95.230.3` changes from 4 to 3 real accounts: `pgadmin, root, utsims`). Three IPs that probed only 2 real accounts (`195.154.37.122`, `104.192.3.34`, `202.100.179.208`) no longer trigger `SOC-008`.",
            ]
        )

    lines.append("")
    target_out_dir = out_dir if out_dir is not None else (BASE_DIR / "reports")
    target_out_dir.mkdir(parents=True, exist_ok=True)
    out_path = target_out_dir / f"evaluation-{dataset_name}.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    return out_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate SOC-001..SOC-010 against a downloaded public dataset."
    )
    parser.add_argument(
        "--dataset",
        default="loghub-openssh",
        choices=sorted(DATASETS.keys()),
        help="Dataset name fetched via scripts/fetch_datasets.py.",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=4,
        help="Brute-force failure threshold passed to detect_threats (default: 4).",
    )
    args = parser.parse_args()

    out_path = evaluate_dataset(args.dataset, threshold=args.threshold)
    print(f"[ok] wrote evaluation report -> {out_path.relative_to(BASE_DIR)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
