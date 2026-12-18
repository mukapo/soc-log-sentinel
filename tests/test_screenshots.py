"""Consistency tests for committed screenshots in docs/screenshots/."""

import re
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SCREENSHOT_DIR = BASE_DIR / "docs" / "screenshots"
README_PATH = BASE_DIR / "README.md"

EXPECTED_SCREENSHOTS = {
    "cli-run.png",
    "web-console-queue.png",
    "web-console-investigation.png",
    "web-console-verdict.png",
    "web-console-shortcuts.png",
    "web-console-empty.png",
}

RETIRED_TOKENS = ("alerts", "detail")


class TestScreenshots(unittest.TestCase):
    def test_directory_contains_exact_expected_screenshots_and_no_others(self) -> None:
        actual = {p.name for p in SCREENSHOT_DIR.glob("*.png") if not p.name.startswith("._")}
        self.assertEqual(actual, EXPECTED_SCREENSHOTS)

    def test_no_retired_screenshot_names_exist(self) -> None:
        for path in SCREENSHOT_DIR.glob("*.png"):
            if path.name.startswith("._"):
                continue
            lower = path.name.lower()
            for retired in RETIRED_TOKENS:
                self.assertNotIn(
                    retired,
                    lower,
                    f"Retired screenshot name token '{retired}' found in {path.name}",
                )

    def test_every_readme_screenshot_reference_exists(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        refs = re.findall(r"docs/screenshots/[A-Za-z0-9._-]+\.png", readme)
        self.assertTrue(refs, "README.md does not reference any docs/screenshots/*.png files")
        for ref in refs:
            full_path = BASE_DIR / ref
            self.assertTrue(full_path.exists(), f"Broken screenshot reference in README.md: {ref}")


if __name__ == "__main__":
    unittest.main()
