# SPDX-FileCopyrightText: 2026 Alp Albayrak
# SPDX-License-Identifier: MIT
"""Regression tests for security regression symlink fail-closed & SARIF URI sanitization across public main."""

from __future__ import annotations

import ast
import json
import os
import tempfile
import unittest
from pathlib import Path

from leakspec.ast_lookahead_guard import build_ast_sarif_report, scan_path_for_ast_lookahead
from leakspec.crelt_agentlens_vendi import build_sarif_crelt_agentlens_report
from leakspec.pattern_guard import build_secret_sarif_report, scan_path_for_secrets
from leakspec.sarif_taxonomy import build_sarif_210_report, sanitize_sarif_uri
from leakspec.scanner import build_sarif_report, load_feature_store_csv

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestBlg5ef11266SymlinkAndSarifHardening(unittest.TestCase):
    def test_pattern_guard_skips_symlink_file_and_dir_escape(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            target = tdp / "repo"
            outside = tdp / "outside"
            target.mkdir()
            outside.mkdir()
            (target / "clean.txt").write_text("hello=world\n", encoding="utf-8")
            (outside / "secret.env").write_text(
                "GITHUB_TOKEN=" + "ghp_" + "1234567890" * 3 + "123456\n",
                encoding="utf-8",
            )
            os.symlink(outside / "secret.env", target / "link_secret.env")
            os.symlink(outside, target / "link_outside_dir")

            res = scan_path_for_secrets(target)
            self.assertEqual(res["files_scanned"], 1)
            self.assertEqual(len(res["findings"]), 0)
            self.assertGreaterEqual(res["files_skipped_symlink"], 2)

    def test_pattern_guard_rejects_direct_symlink_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            real_file = tdp / "real.env"
            real_file.write_text("x=1\n", encoding="utf-8")
            sym = tdp / "sym.env"
            os.symlink(real_file, sym)
            with self.assertRaises(ValueError):
                scan_path_for_secrets(sym)

    def test_ast_lookahead_skips_symlink_file_and_dir_escape(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            target = tdp / "repo"
            outside = tdp / "outside"
            target.mkdir()
            outside.mkdir()
            (target / "clean.py").write_text("x = 1 + 1\n", encoding="utf-8")
            (outside / "leak.py").write_text('df["y"] = df["x"].shift(-1)\n', encoding="utf-8")
            os.symlink(outside / "leak.py", target / "link_leak.py")
            os.symlink(outside, target / "link_outside_dir")

            res = scan_path_for_ast_lookahead(target)
            self.assertEqual(res["files_scanned"], 1)
            self.assertEqual(len(res["findings"]), 0)
            self.assertGreaterEqual(res["files_skipped_symlink"], 2)

    def test_ast_lookahead_rejects_direct_symlink_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            real_py = tdp / "real.py"
            real_py.write_text("x = 1\n", encoding="utf-8")
            sym = tdp / "sym.py"
            os.symlink(real_py, sym)
            with self.assertRaises(ValueError):
                scan_path_for_ast_lookahead(sym)

    def test_scanner_rejects_symlink_csv(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            real_csv = tdp / "real.csv"
            real_csv.write_text("ts,target_ret,f1\n1,0.1,0.2\n", encoding="utf-8")
            sym_csv = tdp / "sym.csv"
            os.symlink(real_csv, sym_csv)
            with self.assertRaises(ValueError):
                load_feature_store_csv(str(sym_csv), target_col="target_ret", time_col="ts")

    def test_sarif_uri_sanitized_across_all_five_exporters(self) -> None:
        mal_js = "javascript:alert(1)#x?q=1"
        mal_file = "file://evil.example/../../etc/passwd"
        self.assertEqual(sanitize_sarif_uri("data/train_v1.json"), "data/train_v1.json")
        self.assertEqual(sanitize_sarif_uri("feature_store.csv"), "feature_store.csv")

        s1 = build_sarif_210_report([{"rule_id": "LS-TIME-001", "message": "m"}], artifact_uri=mal_js)
        s2 = build_sarif_report({"source": mal_file, "coverage_findings": [{"reason": "r", "detail": "m"}], "features": {}})
        s3 = build_secret_sarif_report({"findings": [{"rule_id": "LS-SEC-001", "rule_name": "r", "severity": "error", "file": mal_js, "line": 1, "column": 1, "redacted_match": "***", "match_sha256": "a" * 64}]})
        s4 = build_ast_sarif_report({"findings": [{"rule_id": "LS-AST-001", "rule_name": "r", "severity": "error", "file": mal_file, "line": 1, "column": 1, "detail": "d", "snippet_sha256": "b" * 64}]})
        s5 = build_sarif_crelt_agentlens_report([{"rule_id": "LS-CRELT-001", "message": "m"}], artifact_uri=mal_js)

        for doc in (s1, s2, s3, s4, s5):
            uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertFalse(uri.lower().startswith(("javascript:", "file:", "data:")))
            self.assertNotIn("..", uri)
            self.assertNotIn("?", uri)
            self.assertNotIn("#", uri)
            self.assertNotIn(":", uri)
            self.assertNotIn("%", uri)
            self.assertFalse(uri.startswith("/"))

    def test_affiliation_metadata_preserved(self) -> None:
        cff = (REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8")
        zenodo = json.loads((REPO_ROOT / ".zenodo.json").read_text(encoding="utf-8"))
        self.assertIn("Independent researcher, Istanbul, Türkiye", cff)
        self.assertEqual(zenodo["creators"][0]["affiliation"], "Independent researcher, Istanbul, Türkiye")

    def test_modified_sources_zero_assert_and_zero_chr36(self) -> None:
        for rel in (
            "src/leakspec/sarif_taxonomy.py",
            "src/leakspec/scanner.py",
            "src/leakspec/pattern_guard.py",
            "src/leakspec/ast_lookahead_guard.py",
            "src/leakspec/crelt_agentlens_vendi.py",
        ):
            raw = (REPO_ROOT / rel).read_bytes()
            self.assertEqual(raw.count(bytes([36])), 0, f"ASCII-36 found in {rel}")
            tree = ast.parse(raw.decode("utf-8"))
            self.assertEqual(sum(isinstance(n, ast.Assert) for n in ast.walk(tree)), 0, f"ast.Assert found in {rel}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
