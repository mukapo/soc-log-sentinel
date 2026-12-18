"""Unit tests for SOC Log Sentinel detection engine and log parsers."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from detector import build_report, detect_threats, parse_raw_text


class TestSocDetector(unittest.TestCase):
    def test_detects_post_brute_force_compromise(self) -> None:
        events = [
            {"timestamp": "2026-11-16T09:00:01Z", "host": "DC-01", "event_id": 4625, "user": "alice", "source_ip": "1.2.3.4"},
            {"timestamp": "2026-11-16T09:00:02Z", "host": "DC-01", "event_id": 4625, "user": "alice", "source_ip": "1.2.3.4"},
            {"timestamp": "2026-11-16T09:00:03Z", "host": "DC-01", "event_id": 4625, "user": "alice", "source_ip": "1.2.3.4"},
            {"timestamp": "2026-11-16T09:00:04Z", "host": "DC-01", "event_id": 4625, "user": "alice", "source_ip": "1.2.3.4"},
            {"timestamp": "2026-11-16T09:00:05Z", "host": "DC-01", "event_id": 4624, "user": "alice", "source_ip": "1.2.3.4"},
        ]
        alerts = detect_threats(events, brute_force_threshold=4)
        rule_ids = {a.rule_id for a in alerts}
        self.assertIn("SOC-001", rule_ids)
        self.assertIn("SOC-002", rule_ids)

    def test_detects_privilege_escalation_and_log_clear(self) -> None:
        events = [
            {"timestamp": "2026-11-16T09:05:00Z", "host": "DC-01", "event_id": 4720, "user": "bad_user", "actor": "alice", "source_ip": "1.2.3.4"},
            {"timestamp": "2026-11-16T09:06:00Z", "host": "DC-01", "event_id": 4732, "user": "bad_user", "actor": "alice", "group": "Administrators", "source_ip": "1.2.3.4"},
            {"timestamp": "2026-11-16T09:07:00Z", "host": "DC-01", "event_id": 1102, "user": "bad_user", "source_ip": "127.0.0.1"},
        ]
        alerts = detect_threats(events)
        rule_ids = {a.rule_id for a in alerts}
        self.assertEqual(rule_ids, {"SOC-003", "SOC-004", "SOC-005"})

    def test_detects_encoded_powershell(self) -> None:
        events = [
            {
                "timestamp": "2026-11-16T09:08:00Z",
                "host": "WS-05",
                "event_id": 4688,
                "user": "bob",
                "source_ip": "10.0.0.5",
                "command_line": "powershell.exe -enc SQBFAFgA",
            }
        ]
        alerts = detect_threats(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "SOC-006")

    def test_linux_auth_log_spray_and_sudo_escalation(self) -> None:
        raw_log = "\n".join([
            "Nov 16 09:14:01 web-01 sshd[10]: Failed password for invalid user admin from 9.9.9.9 port 111 ssh2",
            "Nov 16 09:14:02 web-01 sshd[11]: Failed password for invalid user root from 9.9.9.9 port 112 ssh2",
            "Nov 16 09:14:03 web-01 sshd[12]: Failed password for invalid user postgres from 9.9.9.9 port 113 ssh2",
            "Nov 16 09:16:02 web-01 sudo[15]: bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/sbin/usermod -aG sudo backdoor",
        ])
        events = parse_raw_text(raw_log)
        alerts = detect_threats(events)
        rule_ids = {a.rule_id for a in alerts}
        self.assertIn("SOC-008", rule_ids)
        self.assertIn("SOC-007", rule_ids)

    def test_web_access_log_sqli_and_scanner(self) -> None:
        raw_log = (
            '9.9.9.9 - - [16/Nov/2026:10:18:22 +0000] '
            '"GET /products?id=1%27%20or%201=1 HTTP/1.1" 500 1204 "-" "sqlmap/1.7"'
        )
        events = parse_raw_text(raw_log)
        alerts = detect_threats(events)
        rule_ids = {a.rule_id for a in alerts}
        self.assertEqual(rule_ids, {"SOC-009", "SOC-010"})

    def test_clean_traffic_returns_low_risk(self) -> None:
        events = [
            {"timestamp": "2026-11-16T08:00:00Z", "host": "WS-01", "event_id": 4624, "user": "bob", "source_ip": "10.0.0.2"}
        ]
        alerts = detect_threats(events)
        report = build_report(events, alerts, "clean.json")
        self.assertEqual(report.total_alerts, 0)
        self.assertEqual(report.risk_score, 0)
        self.assertEqual(report.risk_level, "LOW")

    def test_pam_without_user_does_not_create_unknown_account_or_false_spray(self) -> None:
        raw_log = "\n".join([
            "Dec 10 07:11:42 LabSZ sshd[24224]: Invalid user chen from 202.100.179.208",
            "Dec 10 07:11:42 LabSZ sshd[24224]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=202.100.179.208 ",
            "Dec 10 07:11:44 LabSZ sshd[24224]: Failed password for invalid user chen from 202.100.179.208 port 32484 ssh2",
            "Dec 10 10:55:07 LabSZ sshd[24914]: Invalid user cheng from 202.100.179.208",
            "Dec 10 10:55:07 LabSZ sshd[24914]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=202.100.179.208 ",
            "Dec 10 10:55:10 LabSZ sshd[24914]: Failed password for invalid user cheng from 202.100.179.208 port 32891 ssh2",
        ])
        events = parse_raw_text(raw_log)
        self.assertFalse(any(e.get("user") == "unknown" for e in events))
        alerts = detect_threats(events, brute_force_threshold=4)
        self.assertEqual(alerts, [])

    def test_bracketed_non_json_log_does_not_crash_auto_parser(self) -> None:
        raw_log = "[Sun Dec 04 04:47:44 2005] [error] mod_jk child workerEnv in error state 6"
        events = parse_raw_text(raw_log)
        self.assertEqual(events, [])


if __name__ == "__main__":
    unittest.main()
