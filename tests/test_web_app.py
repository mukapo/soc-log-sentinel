"""Unit tests for the local triage console server and front-end constraints."""

import re
import sys
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "src"))

import web_app  # noqa: E402


class TestWebConsole(unittest.TestCase):
    def test_static_assets_exist_and_have_zero_third_party_urls(self) -> None:
        web_dir = BASE_DIR / "src" / "web"
        for filename in ("index.html", "styles.css", "app.js"):
            path = web_dir / filename
            self.assertTrue(path.exists(), f"Missing static asset: {path}")
            content = path.read_text(encoding="utf-8")
            self.assertNotIn("http://", content, f"External HTTP URL found in {filename}")
            self.assertNotIn("https://", content, f"External HTTPS URL found in {filename}")

    def test_severity_colours_only_used_in_chips_and_row_borders(self) -> None:
        css = (BASE_DIR / "src" / "web" / "styles.css").read_text(encoding="utf-8")
        for idx, line in enumerate(css.splitlines(), 1):
            if "var(--sev-" in line:
                is_allowed = (
                    line.strip().startswith(".queue-row--")
                    or line.strip().startswith(".sev-chip--")
                )
                self.assertTrue(
                    is_allowed,
                    f"Severity colour used outside chip/row border on styles.css line {idx}: {line}",
                )

    def test_context_and_enrichment_use_last_analysis_events(self) -> None:
        web_app.LAST_ANALYSIS["events"] = [
            {
                "timestamp": "Dec 10 07:27:52",
                "host": "LabSZ",
                "event_id": 4625,
                "user": "root",
                "source_ip": "10.0.0.99",
                "status": "Failure",
                "details": "Failed password for root from 10.0.0.99",
            },
            {
                "timestamp": "Dec 10 07:28:05",
                "host": "LabSZ",
                "event_id": 4625,
                "user": "pgadmin",
                "source_ip": "10.0.0.99",
                "status": "Failure",
                "details": "Failed password for invalid user pgadmin from 10.0.0.99",
            },
        ]
        ctx = web_app.get_entity_context(source_ip="10.0.0.99")
        self.assertEqual(len(ctx), 2)
        self.assertEqual(ctx[0]["user"], "root")

        enr = web_app.enrich_ip("10.0.0.99", "root")
        self.assertEqual(enr["first_seen"], "Dec 10 07:27:52")
        self.assertEqual(enr["last_seen"], "Dec 10 07:28:05")
        self.assertEqual(enr["ip_occurrences"], 2)
        self.assertIn("RFC1918", enr["scope"])


if __name__ == "__main__":
    unittest.main()
