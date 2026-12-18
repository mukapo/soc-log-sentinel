"""Unit tests for the evaluation harness (scripts/evaluate.py)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "src"))
sys.path.insert(0, str(BASE_DIR / "scripts"))

from detector import Alert  # noqa: E402
from evaluate import (  # noqa: E402
    VERDICT_FP,
    VERDICT_TP,
    VERDICT_UNMEASURED,
    classify_alert,
    evaluate_dataset,
)


def _make_alert(
    rule_id: str,
    user: str = "alice",
    source_ip: str = "112.95.230.3",
    evidence: str = "test evidence",
) -> Alert:
    return Alert(
        rule_id=rule_id,
        title=f"Test {rule_id}",
        severity="HIGH",
        mitre_tactic="Credential Access",
        mitre_technique="T1110",
        host="TEST-HOST",
        source_ip=source_ip,
        user=user,
        timestamp="2026-12-18T10:00:00Z",
        evidence=evidence,
        remediation="Test remediation",
    )


class TestEvaluateHarness(unittest.TestCase):
    def test_classify_alert_verdicts_across_all_ten_rules(self) -> None:
        cases = [
            (_make_alert("SOC-001", user="root", source_ip="198.51.100.10"), VERDICT_TP),
            (_make_alert("SOC-001", user="unknown", source_ip="198.51.100.10"), VERDICT_FP),
            (_make_alert("SOC-002", user="alice", source_ip="198.51.100.10"), VERDICT_TP),
            (_make_alert("SOC-002", user="alice", source_ip="127.0.0.1"), VERDICT_FP),
            (_make_alert("SOC-003", user="new_user", evidence="Account 'new_user' created by 'alice'."), VERDICT_UNMEASURED),
            (_make_alert("SOC-003", user="new_user", evidence="Account 'new_user' created by 'SYSTEM'."), VERDICT_FP),
            (_make_alert("SOC-004", source_ip="112.95.230.3", evidence="Added to Administrators."), VERDICT_TP),
            (_make_alert("SOC-004", source_ip="10.0.0.5", evidence="Added to Administrators by 'alice'."), VERDICT_UNMEASURED),
            (_make_alert("SOC-005", user="bad_user"), VERDICT_TP),
            (_make_alert("SOC-005", user="SYSTEM"), VERDICT_FP),
            (_make_alert("SOC-006", user="bob", evidence="powershell.exe -w hidden IEX (Net.WebClient)"), VERDICT_TP),
            (_make_alert("SOC-006", user="bob", evidence="powershell.exe -enc SQBFAFgA"), VERDICT_UNMEASURED),
            (_make_alert("SOC-006", user="sccm", evidence="powershell.exe -enc SQBFAFgA"), VERDICT_FP),
            (_make_alert("SOC-007", user="bob", evidence="sudo usermod -aG sudo backdoor"), VERDICT_TP),
            (_make_alert("SOC-007", user="ansible", evidence="sudo visudo"), VERDICT_FP),
            (_make_alert("SOC-008", user="admin, root, oracle"), VERDICT_TP),
            (_make_alert("SOC-008", user="chen, cheng, unknown"), VERDICT_FP),
            (_make_alert("SOC-009", source_ip="198.51.100.10", evidence="GET /products?id=1%27%20or%201=1"), VERDICT_TP),
            (_make_alert("SOC-009", source_ip="127.0.0.1", evidence="GET /products?id=1%27%20or%201=1"), VERDICT_FP),
            (_make_alert("SOC-010", source_ip="112.95.230.3", evidence="Scanner UA: sqlmap/1.7"), VERDICT_TP),
            (_make_alert("SOC-010", source_ip="10.0.0.25", evidence="Scanner UA: Nuclei"), VERDICT_FP),
            (_make_alert("SOC-999"), VERDICT_UNMEASURED),
        ]
        for alert, expected in cases:
            verdict, reason = classify_alert(alert)
            self.assertEqual(verdict, expected, msg=f"{alert.rule_id} ({alert.user}/{alert.source_ip}): {reason}")
            self.assertTrue(reason)

    def test_evaluate_dataset_writes_report_and_excludes_unmeasured_from_denominator(self) -> None:
        fixture_events = [
            # 4 failed logins -> SOC-001 TP (measured)
            {"timestamp": "2026-12-18T10:00:01Z", "host": "DC-01", "event_id": 4625, "user": "alice", "source_ip": "198.51.100.9"},
            {"timestamp": "2026-12-18T10:00:02Z", "host": "DC-01", "event_id": 4625, "user": "alice", "source_ip": "198.51.100.9"},
            {"timestamp": "2026-12-18T10:00:03Z", "host": "DC-01", "event_id": 4625, "user": "alice", "source_ip": "198.51.100.9"},
            {"timestamp": "2026-12-18T10:00:04Z", "host": "DC-01", "event_id": 4625, "user": "alice", "source_ip": "198.51.100.9"},
            # Account creation without ticket context -> SOC-003 UNMEASURED (excluded from denominator)
            {"timestamp": "2026-12-18T10:01:00Z", "host": "DC-01", "event_id": 4720, "user": "temp_acct", "actor": "alice", "source_ip": "10.0.0.5"},
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            raw_file = tmp / "fixture.json"
            raw_file.write_text(json.dumps(fixture_events), encoding="utf-8")

            report_path = evaluate_dataset(
                dataset_name="unit-fixture",
                threshold=4,
                raw_path=raw_file,
                out_dir=tmp,
            )
            content = report_path.read_text(encoding="utf-8")

            self.assertIn("## Run Metadata", content)
            self.assertIn("## Per-Rule Precision Table (`SOC-001` .. `SOC-010`)", content)
            self.assertIn("## Rules not measured on this dataset", content)
            self.assertIn("## False-Positive Analysis", content)
            # Denominator must be 1 measured alert (SOC-001 TP), NOT 2!
            self.assertIn(
                "Measured rules: **1 of 10** — 1 measured alerts (1 TP, 0 FP), precision **100.0%** (unmeasured rules excluded; 1 unmeasured alerts)",
                content,
            )
            self.assertIn("| `SOC-003` | Unauthorized Local Account Creation | Fired 1 alert(s), all classified as UNMEASURED", content)

    def test_evaluate_dataset_handles_zero_measured_alerts(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            raw_file = tmp / "empty.log"
            raw_file.write_text("[Sun Dec 04 04:47:44 2005] [notice] workerEnv.init() ok\n", encoding="utf-8")

            report_path = evaluate_dataset(
                dataset_name="unit-empty",
                threshold=4,
                raw_path=raw_file,
                out_dir=tmp,
            )
            content = report_path.read_text(encoding="utf-8")
            self.assertIn("Measured rules: **0 of 10** — 0 measured alerts (0 TP, 0 FP), precision **N/A**", content)


if __name__ == "__main__":
    unittest.main()
