# SPDX-License-Identifier: MIT
"""Pytest / unittest suite for LeakSpec CLI scan-secrets (synthetic fixtures only)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = str(REPO_ROOT / "src")
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
BENIGN_FIXTURE = FIXTURES_DIR / "benign_sample.env"
LEAK_FIXTURE = FIXTURES_DIR / "synthetic_leak_sample.env"
BENIGN_JSON_FIXTURE = FIXTURES_DIR / "benign_config.json"
LEAK_JSON_FIXTURE = FIXTURES_DIR / "synthetic_config_leak.json"
SUPPRESSED_FIXTURE = FIXTURES_DIR / "inline_suppressed_sample.env"


def _run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = SRC_DIR if not existing else f"{SRC_DIR}{os.pathsep}{existing}"
    return subprocess.run(
        [sys.executable, "-m", *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class TestPatternGuardCLI(unittest.TestCase):
    def test_help_lists_scan_secrets_subcommand(self) -> None:
        p_root = _run_cli(["leakspec", "--help"])
        self.assertEqual(p_root.returncode, 0, msg=p_root.stderr)
        self.assertIn("scan-secrets", p_root.stdout)

        p_sub = _run_cli(["leakspec", "scan-secrets", "--help"])
        self.assertEqual(p_sub.returncode, 0, msg=p_sub.stderr)
        self.assertIn("--path", p_sub.stdout)
        self.assertIn("--exclude", p_sub.stdout)
        self.assertIn("--min-severity", p_sub.stdout)
        self.assertIn("--sarif-out", p_sub.stdout)

    def test_benign_fixture_scans_clean_exit_0(self) -> None:
        self.assertTrue(BENIGN_FIXTURE.is_file(), msg="benign fixture missing")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            j_out = tmp / "benign.json"
            s_out = tmp / "benign.sarif"
            proc = _run_cli(
                [
                    "leakspec",
                    "scan-secrets",
                    "--path",
                    str(BENIGN_FIXTURE),
                    "--json-out",
                    str(j_out),
                    "--sarif-out",
                    str(s_out),
                ]
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            rep = json.loads(proc.stdout)
            self.assertEqual(rep["verdict"], "SECRET_CLEAN")
            self.assertEqual(rep["findings_count"], 0)
            self.assertEqual(rep["files_scanned"], 1)
            self.assertEqual(len(rep["receipt_sha256"]), 64)
            sarif = json.loads(s_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"], [])

    def test_synthetic_leak_fixture_detected_exit_2_and_redacted(self) -> None:
        self.assertTrue(LEAK_FIXTURE.is_file(), msg="synthetic leak fixture missing")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            j1, s1 = tmp / "l1.json", tmp / "l1.sarif"
            j2, s2 = tmp / "l2.json", tmp / "l2.sarif"
            base = ["leakspec", "scan-secrets", "--path", str(LEAK_FIXTURE)]
            p1 = _run_cli(base + ["--json-out", str(j1), "--sarif-out", str(s1)])
            p2 = _run_cli(base + ["--json-out", str(j2), "--sarif-out", str(s2)])

            self.assertEqual(p1.returncode, 2, msg=p1.stderr)
            self.assertEqual(p2.returncode, 2, msg=p2.stderr)
            self.assertEqual(p1.stdout, p2.stdout)
            self.assertEqual(j1.read_bytes(), j2.read_bytes())
            self.assertEqual(s1.read_bytes(), s2.read_bytes())

            rep = json.loads(j1.read_text(encoding="utf-8"))
            self.assertEqual(rep["verdict"], "SECRET_LEAK_DETECTED")
            self.assertGreaterEqual(rep["findings_count"], 3)
            self.assertNotIn("ls_synth_9xK2mP7qR4vT8wZ1bN5cF3hJ6", p1.stdout)
            self.assertNotIn("tok_fixture_A8dE2gH5jK9mN3pQ7rS1tV4", p1.stdout)
            sarif = json.loads(s1.read_text(encoding="utf-8"))
            self.assertEqual(len(sarif["runs"][0]["results"]), rep["findings_count"])

    def test_benign_json_fixture_clean_exit_0(self) -> None:
        self.assertTrue(BENIGN_JSON_FIXTURE.is_file(), msg="benign JSON fixture missing")
        proc = _run_cli(["leakspec", "scan-secrets", "--path", str(BENIGN_JSON_FIXTURE)])
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["verdict"], "SECRET_CLEAN")
        self.assertEqual(rep["findings_count"], 0)

    def test_synthetic_json_leak_fixture_exit_2_and_redacted(self) -> None:
        self.assertTrue(LEAK_JSON_FIXTURE.is_file(), msg="synthetic JSON leak fixture missing")
        proc = _run_cli(["leakspec", "scan-secrets", "--path", str(LEAK_JSON_FIXTURE)])
        self.assertEqual(proc.returncode, 2, msg=proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["verdict"], "SECRET_LEAK_DETECTED")
        self.assertGreaterEqual(rep["findings_count"], 4)
        rule_ids = {f["rule_id"] for f in rep["findings"]}
        self.assertTrue({"LS-SEC-003", "LS-SEC-006"}.issubset(rule_ids))
        self.assertNotIn("ls_json_synth_Key0123456789AbCdEfGh", proc.stdout)
        self.assertNotIn("SynthPass987", proc.stdout)

    def test_inline_ignore_suppression_fixture_exit_0(self) -> None:
        self.assertTrue(SUPPRESSED_FIXTURE.is_file(), msg="inline suppressed fixture missing")
        proc = _run_cli(["leakspec", "scan-secrets", "--path", str(SUPPRESSED_FIXTURE)])
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["verdict"], "SECRET_CLEAN")
        self.assertEqual(rep["findings_count"], 0)
        self.assertEqual(rep["suppressed_lines_count"], 1)

    def test_all_eight_rules_and_binary_skip_in_synthetic_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "clean.txt").write_text("APP=demo\nAPI_KEY=placeholder\n", encoding="utf-8")
            (tmp / "binary.bin").write_bytes(b"\x00\x01\x02API_KEY=not_scanned_binary")
            synthetic_lines = [
                "CLOUD_ID=" + "AK" + "IA0000SYNTHETIC999",
                "VCS_TOK=" + "gh" + "p_" + "SyntheticFixture00000000000000000001",
                "API_KEY=ls_synth_dir_7pQ9rS2tU4vW6xY8zA1",
                "-" * 5 + "BEGIN RSA PRIVATE " + "KEY" + "-" * 5,
                "JWT=" + "ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiJzeW50aCJ9.SynthSig9xK2mP7q",
                "DB=" + "postgresql://" + "demo_u" + ":" + "SynthPass987" + "@localhost:5432/app",
                "SLACK=" + "xox" + "b-0000000000-0000000000-SyntheticDirTok01",
                "PROV=" + "sk" + "-SynthDirApiKey0123456789AbCdEf",
            ]
            (tmp / "synthetic_all_rules.txt").write_text("\n".join(synthetic_lines) + "\n", encoding="utf-8")

            proc = _run_cli(["leakspec", "scan-secrets", "--path", str(tmp)])
            self.assertEqual(proc.returncode, 2, msg=proc.stderr)
            rep = json.loads(proc.stdout)
            self.assertEqual(rep["files_scanned"], 2)
            self.assertEqual(rep["files_skipped_binary"], 1)
            rule_ids = {f["rule_id"] for f in rep["findings"]}
            self.assertEqual(
                rule_ids,
                {
                    "LS-SEC-001",
                    "LS-SEC-002",
                    "LS-SEC-003",
                    "LS-SEC-004",
                    "LS-SEC-005",
                    "LS-SEC-006",
                    "LS-SEC-007",
                    "LS-SEC-008",
                },
            )

    def test_exclude_glob_and_min_severity_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            jwt_line = "JWT=" + "ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiJzeW50aCJ9.SynthSig9xK2mP7q\n"
            (tmp / "jwt_only.txt").write_text(jwt_line, encoding="utf-8")
            (tmp / "ignored.lock").write_text("API_KEY=ls_synth_lock_7pQ9rS2tU4vW6xY8zA1\n", encoding="utf-8")

            p_warn = _run_cli(["leakspec", "scan-secrets", "--path", str(tmp), "--exclude", "*.lock"])
            self.assertEqual(p_warn.returncode, 2, msg=p_warn.stderr)
            rep_warn = json.loads(p_warn.stdout)
            self.assertEqual(rep_warn["files_skipped_excluded"], 1)
            self.assertEqual({f["rule_id"] for f in rep_warn["findings"]}, {"LS-SEC-005"})

            p_err = _run_cli(
                [
                    "leakspec",
                    "scan-secrets",
                    "--path",
                    str(tmp),
                    "--exclude",
                    "*.lock",
                    "--min-severity",
                    "error",
                ]
            )
            self.assertEqual(p_err.returncode, 0, msg=p_err.stderr)
            rep_err = json.loads(p_err.stdout)
            self.assertEqual(rep_err["verdict"], "SECRET_CLEAN")
            self.assertEqual(rep_err["findings_count"], 0)

    def test_src_tree_self_scan_clean_exit_0(self) -> None:
        proc = _run_cli(["leakspec", "scan-secrets", "--path", str(REPO_ROOT / "src" / "leakspec")])
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["verdict"], "SECRET_CLEAN")
        self.assertEqual(rep["findings_count"], 0)
        self.assertEqual(rep["suppressed_lines_count"], 0)

    def test_missing_path_returns_exit_1_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "does_not_exist.env"
            proc = _run_cli(["leakspec", "scan-secrets", "--path", str(missing)])
            self.assertEqual(proc.returncode, 1)
            self.assertNotIn("Traceback", proc.stderr)
            err = json.loads(proc.stderr)
            self.assertEqual(err["status"], "CLI_INPUT_ERROR")
            self.assertEqual(err["error_type"], "FileNotFoundError")


if __name__ == "__main__":
    unittest.main()
