"""The release version is the same everywhere it is shown."""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from app_version import APP_VERSION  # noqa: E402


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def _first_match(pattern: str, text: str) -> str:
    match = re.search(pattern, text, re.MULTILINE)
    return match.group(1) if match else ""


VERSION_PATTERN = r"\d+\.\d+\.\d+(?:-(?:p|RC)[1-9]\d*)?"


class VersionConsistencyTests(unittest.TestCase):
    def test_version_is_semantic(self):
        self.assertRegex(APP_VERSION, rf"^{VERSION_PATTERN}$")

    def test_candidate_is_distinct_from_the_stable_release(self):
        sample = "## [4.0.0-RC1] - Release candidate\n## [3.9.0] - 2026-12-20"
        self.assertEqual(_first_match(rf"^## \[({VERSION_PATTERN})\]", sample), "4.0.0-RC1")
        self.assertEqual(_first_match(r"^## \[(\d+\.\d+\.\d+)\] - \d{4}-", sample), "3.9.0")
        for invalid in ("4.0.0-RC", "4.0.0-RC0", "4.0.0-p0"):
            self.assertIsNone(re.fullmatch(VERSION_PATTERN, invalid))

    def test_installers_match(self):
        self.assertEqual(_first_match(r'^VERSION="([^"]+)"', _read("install.sh")), APP_VERSION)
        self.assertEqual(_first_match(r'^\$VERSION = "([^"]+)"', _read("install.ps1")), APP_VERSION)

    def test_readme_badge_matches(self):
        badge = _first_match(r"img\.shields\.io/badge/version-([0-9][^-]*(?:--[a-z]+)?)-", _read("README.md"))
        release = _first_match(r"^## \[(\d+\.\d+\.\d+)\] - \d{4}-", _read("CHANGELOG.md"))
        self.assertEqual(badge, release)
        self.assertIn(f"releases/tag/v{release}", _read("README.md"))

    def test_latest_changelog_release_matches(self):
        changelog = _read("CHANGELOG.md")
        self.assertEqual(_first_match(rf"^## \[({VERSION_PATTERN})\]", changelog), APP_VERSION)
        if f"## [{APP_VERSION}] - Local review" in changelog:
            self.assertIn(f"Local review build {APP_VERSION}", _read("README.md"))
            series = "_".join(APP_VERSION.split(".")[:2])
            qualification = f"docs/QUALIFICATION_{series}.md"
            self.assertIn(f"[{APP_VERSION}]: {qualification}", changelog)
            self.assertTrue((ROOT / qualification).is_file())
        released = _first_match(r"^## \[(\d+\.\d+\.\d+)\] - \d{4}-\d{2}-\d{2}", changelog)
        self.assertTrue(released)
        if released != APP_VERSION:
            if "-RC" in APP_VERSION:
                self.assertIn(f"## [{APP_VERSION}] - Release candidate", changelog)
                self.assertIn(f"[Release candidate {APP_VERSION}]", _read("README.md"))
                self.assertIn(f"[{APP_VERSION}]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v{APP_VERSION}", changelog)
                self.assertTrue((ROOT / "docs" / f"RELEASE_{APP_VERSION.replace('.', '_').replace('-', '_')}.md").is_file())
            else:
                self.assertIn(f"## [{APP_VERSION}] - Local review", changelog)
            self.assertIn(f"Current release [{released}]", _read("README.md"))
        self.assertIn(f"[{released}]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v{released}", changelog)

    def test_new_configs_record_the_app_version(self):
        from config_manager import AppConfig

        self.assertEqual(AppConfig.__dataclass_fields__["version"].default, APP_VERSION)


if __name__ == "__main__":
    unittest.main()
