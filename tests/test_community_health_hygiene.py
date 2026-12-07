"""Verifier-first community health and OSS hygiene tests for leakspec-cli."""

from __future__ import annotations

from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_CURRENCY_BYTE = 36


class TestCommunityHealthHygiene(unittest.TestCase):
    def test_01_required_community_health_files_exist(self) -> None:
        required = (
            "LICENSE",
            "README.md",
            "CODE_OF_CONDUCT.md",
            "CONTRIBUTING.md",
            ".github/ISSUE_TEMPLATE/bug_report.md",
            ".github/ISSUE_TEMPLATE/feature_request.md",
            ".github/PULL_REQUEST_TEMPLATE.md",
        )
        missing = [rel for rel in required if not (REPO_ROOT / rel).is_file()]
        self.assertEqual(missing, [], f"Missing community health files: {missing}")

    def test_02_issue_templates_have_yaml_frontmatter_and_no_forbidden_byte(self) -> None:
        for rel in (
            ".github/ISSUE_TEMPLATE/bug_report.md",
            ".github/ISSUE_TEMPLATE/feature_request.md",
            ".github/PULL_REQUEST_TEMPLATE.md",
        ):
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing {rel}")
            raw = p.read_bytes()
            self.assertNotIn(FORBIDDEN_CURRENCY_BYTE, raw, f"Forbidden currency byte in {rel}")
            txt = raw.decode("utf-8")
            if "ISSUE_TEMPLATE" in rel:
                self.assertTrue(txt.startswith("---\n"), f"Missing YAML frontmatter in {rel}")
                self.assertIn("name:", txt)
                self.assertIn("about:", txt)
            else:
                self.assertIn("## Summary", txt)
                self.assertIn("## Verification", txt)

    def test_03_mit_license_present_and_unmodified(self) -> None:
        lic = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("MIT License", lic)
        self.assertIn("Permission is hereby granted, free of charge", lic)


if __name__ == "__main__":
    unittest.main(verbosity=2)
