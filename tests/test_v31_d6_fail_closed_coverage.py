"""Regression tests for LS31-D6 (fail-closed zero-active/insufficient-data gate) and LS31-D7 (SARIF driver version parity)."""

from __future__ import annotations

import json
import math
import tempfile
import unittest
from pathlib import Path

import leakspec
from leakspec.cli import main as cli_main
from leakspec.scanner import audit_csv_file, audit_feature_store, build_sarif_report


class TestV31D6FailClosedCoverage(unittest.TestCase):
    def test_one_row_csv_fails_closed_with_ls_data_001(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "one_row.csv"
            sarif_p = Path(td) / "one_row.sarif.json"
            p.write_text(
                "timestamp,target,f1\n2026-01-01T00:00:00Z,1.0,2.0\n",
                encoding="utf-8",
            )
            rc = cli_main([
                "scan", "--csv", str(p), "--target-col", "target",
                "--time-col", "timestamp", "--sarif-out", str(sarif_p),
            ])
            self.assertEqual(rc, 3)
            rep = audit_csv_file(str(p), target_col="target", time_col="timestamp")
            self.assertEqual(rep["store_verdict"], "INSUFFICIENT_DATA")
            self.assertEqual(rep["exit_code_recommended"], 3)
            reasons = {f["reason"] for f in rep["coverage_findings"]}
            self.assertIn("ZERO_ACTIVE_FEATURES", reasons)
            self.assertIn("INSUFFICIENT_SAMPLES", reasons)
            self.assertIn("CONSTANT_ZERO_VARIANCE_TARGET", reasons)
            sarif = json.loads(sarif_p.read_text(encoding="utf-8"))
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["version"], leakspec.__version__)
            rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
            self.assertIn("LS-DATA-001", rule_ids)
            self.assertEqual(rule_ids[3], "LS-DATA-001")
            self.assertTrue(
                any(r["ruleId"] == "LS-DATA-001" and r["ruleIndex"] == 3 for r in run["results"])
            )

    def test_all_constant_features_fail_closed(self) -> None:
        n = 60
        target = [math.sin(i / 3.0) for i in range(n)]
        features = {"f_const_1": [5.0] * n, "f_const_2": [0.0] * n}
        rep = audit_feature_store(target=target, features=features)
        self.assertEqual(rep["d_active_features"], 0)
        self.assertEqual(rep["d_skipped_features"], 2)
        self.assertEqual(rep["store_verdict"], "INSUFFICIENT_DATA")
        self.assertEqual(rep["exit_code_recommended"], 3)
        reasons = [f["reason"] for f in rep["coverage_findings"]]
        self.assertEqual(reasons, ["ZERO_ACTIVE_FEATURES"])
        sarif = build_sarif_report(rep)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "LS-DATA-001")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["version"], "3.1.0")

    def test_short_series_with_nonconstant_feature_fails_closed(self) -> None:
        n = 12
        target = [math.sin(i * 0.7) for i in range(n)]
        features = {"f1": [math.cos(i * 0.5) for i in range(n)]}
        rep = audit_feature_store(target=target, features=features)
        self.assertEqual(rep["store_verdict"], "INSUFFICIENT_DATA")
        self.assertEqual(rep["exit_code_recommended"], 3)
        reasons = {f["reason"] for f in rep["coverage_findings"]}
        self.assertIn("INSUFFICIENT_SAMPLES", reasons)

    def test_constant_target_fails_closed(self) -> None:
        n = 60
        target = [1.25] * n
        features = {"f1": [math.sin(i / 4.0) for i in range(n)]}
        rep = audit_feature_store(target=target, features=features)
        self.assertEqual(rep["store_verdict"], "INSUFFICIENT_DATA")
        self.assertEqual(rep["exit_code_recommended"], 3)
        reasons = {f["reason"] for f in rep["coverage_findings"]}
        self.assertIn("CONSTANT_ZERO_VARIANCE_TARGET", reasons)

    def test_empty_feature_dict_fails_closed(self) -> None:
        target = [math.sin(i / 3.0) for i in range(60)]
        rep = audit_feature_store(target=target, features={})
        self.assertEqual(rep["store_verdict"], "INSUFFICIENT_DATA")
        self.assertEqual(rep["exit_code_recommended"], 3)
        self.assertEqual(rep["d_total_features"], 0)
        self.assertEqual(rep["d_active_features"], 0)

    def test_sarif_driver_version_matches_package_version(self) -> None:
        target = [math.sin(i / 3.0) for i in range(60)]
        rep = audit_feature_store(target=target, features={})
        sarif = build_sarif_report(rep)
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["version"], leakspec.__version__)


if __name__ == "__main__":
    unittest.main()
