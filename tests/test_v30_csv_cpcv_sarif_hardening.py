# SPDX-License-Identifier: MIT
"""Regression & property-based test suite for LS30-D0..D4 hardening:
- LS30-D0: Repo-wide zero ASCII-36 and clean forensic hygiene
- LS30-D1: Fail-closed empty/whitespace/null/NaN timestamp detection (LS-TIME-001)
- LS30-D2: Fail-closed duplicate/empty CSV header rejection (prevents silent overwrite & length skew)
- LS30-D3: generate_cpcv_splits point-in-time (t_avail <= t_start) and monotonicity guard
- LS30-D4: OASIS SARIF v2.1.0 Section 3.27.5 ruleIndex soundness for non-L1..L5 rule IDs
"""

from __future__ import annotations

import csv
import os
import random
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from leakspec.cpcv_embargo import LabelSpan, audit_cpcv_splits, generate_cpcv_splits
from leakspec.sarif_taxonomy import SARIF_RULE_TAXONOMY, build_sarif_210_report
from leakspec.scanner import audit_csv_file, build_sarif_report, load_feature_store_csv


def _write_rows(path: str, rows: list[list[object]]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        csv.writer(f).writerows(rows)


class TestV30CsvCpcvSarifHardening(unittest.TestCase):
    def test_ls30_d1_blank_and_null_timestamps_fail_closed(self) -> None:
        rng = random.Random(20261129)
        t0 = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
        for bad_token in ("", "   ", "NaN", "null", "None", "NA"):
            with tempfile.TemporaryDirectory() as td:
                p_all = os.path.join(td, "all_missing.csv")
                rows: list[list[object]] = [["ts", "target_ret", "f1"]]
                for i in range(120):
                    rows.append([bad_token, f"{rng.gauss(0, 1):.6f}", f"{rng.gauss(0, 1):.6f}"])
                _write_rows(p_all, rows)
                loaded = load_feature_store_csv(p_all, target_col="target_ret", time_col="ts")
                self.assertFalse(loaded["timestamp_monotonic"])
                self.assertEqual(loaded["missing_timestamp_rows"], 120)
                self.assertGreaterEqual(loaded["non_monotonic_events"], 120)

                rep = audit_csv_file(
                    p_all, target_col="target_ret", time_col="ts", enable_mv_kk=False
                )
                self.assertEqual(rep["store_verdict"], "LEAK_DETECTED")
                self.assertEqual(rep["exit_code_recommended"], 2)
                self.assertTrue(rep["timestamp_violation"])
                self.assertEqual(rep["csv_metadata"]["missing_timestamp_rows"], 120)
                sarif = build_sarif_report(rep)
                self.assertIn("LS-TIME-001", [r["ruleId"] for r in sarif["runs"][0]["results"]])

                # Single missing timestamp inside an otherwise valid UTC stream
                p_one = os.path.join(td, "one_missing.csv")
                rows2: list[list[object]] = [["ts", "target_ret", "f1"]]
                for i in range(120):
                    ts_s = bad_token if i == 50 else (t0 + timedelta(hours=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    rows2.append([ts_s, f"{rng.gauss(0, 1):.6f}", f"{rng.gauss(0, 1):.6f}"])
                _write_rows(p_one, rows2)
                loaded2 = load_feature_store_csv(
                    p_one, target_col="target_ret", time_col="ts", sort_by_time=True
                )
                self.assertFalse(loaded2["timestamp_monotonic"])
                self.assertEqual(loaded2["missing_timestamp_rows"], 1)

    def test_ls30_d2_duplicate_and_empty_csv_headers_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_dup = os.path.join(td, "dup_feature.csv")
            _write_rows(
                p_dup,
                [
                    ["ts", "target_ret", "f1", "f1"],
                    ["1", "0.1", "9.9", "0.2"],
                    ["2", "0.2", "8.8", "0.3"],
                ],
            )
            with self.assertRaisesRegex(ValueError, "Duplicate CSV header"):
                load_feature_store_csv(p_dup, target_col="target_ret", time_col="ts")

            p_dup_target = os.path.join(td, "dup_target.csv")
            _write_rows(
                p_dup_target,
                [
                    ["ts", "target_ret", "target_ret", "f1"],
                    ["1", "0.1", "0.9", "0.2"],
                ],
            )
            with self.assertRaisesRegex(ValueError, "Duplicate CSV header"):
                load_feature_store_csv(p_dup_target, target_col="target_ret", time_col="ts")

            p_empty = os.path.join(td, "empty_hdr.csv")
            _write_rows(
                p_empty,
                [
                    ["ts", "target_ret", ""],
                    ["1", "0.1", "0.2"],
                ],
            )
            with self.assertRaisesRegex(ValueError, "Empty or non-string CSV header"):
                load_feature_store_csv(p_empty, target_col="target_ret", time_col="ts")

    def test_ls30_d3_generate_cpcv_splits_rejects_non_monotonic_and_pit_leaks(self) -> None:
        # Non-monotonic t_start
        non_mono = [LabelSpan(i, float(20 - i), float(22 - i), t_avail=float(20 - i)) for i in range(12)]
        with self.assertRaisesRegex(ValueError, "Non-monotonic span ordering"):
            generate_cpcv_splits(non_mono, n_groups=4, n_test_groups=1, embargo_bars=1)

        # Point-in-time leak: t_avail > t_start
        pit_bad = [
            LabelSpan(i, float(i), float(i + 2), t_avail=float(i + 0.5 if i == 7 else i))
            for i in range(12)
        ]
        with self.assertRaisesRegex(ValueError, "Point-in-time violation"):
            generate_cpcv_splits(pit_bad, n_groups=4, n_test_groups=1, embargo_bars=1)

        # Valid monotonic PIT-safe spans generate splits that pass audit_cpcv_splits cleanly
        rng = random.Random(20261129)
        for trial in range(25):
            n = rng.randint(18, 36)
            t_cur = 0.0
            good_spans: list[LabelSpan] = []
            for i in range(n):
                t_cur += rng.uniform(0.0, 2.0)
                horizon = rng.uniform(0.5, 4.0)
                avail = t_cur - rng.uniform(0.0, 1.0)
                good_spans.append(LabelSpan(i, t_cur, t_cur + horizon, t_avail=avail))
            gen = generate_cpcv_splits(good_spans, n_groups=4, n_test_groups=1, embargo_bars=2)
            raw = [(s.train_indices, s.test_indices) for s in gen["splits"]]
            aud = audit_cpcv_splits(good_spans, raw, min_embargo_bars=2)
            self.assertEqual(aud["verdict"], "CPCV_CLEAN", f"trial={trial}")

    def test_ls30_d4_sarif_rule_index_soundness_oasis_3_27_5(self) -> None:
        known_ids = [str(r["id"]) for r in SARIF_RULE_TAXONOMY]
        findings = [
            {"rule_id": rid, "severity": "error", "detail": f"known {rid}"}
            for rid in known_ids
        ] + [
            {"rule_id": "LS-TIME-009", "severity": "error", "detail": "CRELT violation"},
            {"rule_id": "LS-TIME-010", "severity": "warning", "detail": "AgentLens violation"},
            {"rule_id": "LS-TIME-011", "severity": "error", "detail": "AST Vendi violation"},
            {"rule_id": "CUSTOM-RULE-999", "severity": "note", "detail": "Custom check"},
        ]
        sarif = build_sarif_210_report(findings)
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), len(findings))
        for res in results:
            rid = res["ruleId"]
            if rid in known_ids:
                self.assertIn("ruleIndex", res)
                self.assertEqual(rules[res["ruleIndex"]]["id"], rid)
            else:
                self.assertNotIn("ruleIndex", res)


if __name__ == "__main__":
    unittest.main()
