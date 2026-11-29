# SPDX-License-Identifier: MIT
"""End-to-end regression suite for LeakSpec-CLI v2.7.1 L1-L4 hardening:
- L1: Non-monotonic CSV timestamps fail closed (LEAK_DETECTED, exit_code=2, LS-TIME-001 SARIF)
- L2a: Numeric epoch ordering [8, 9, 10, 11] compares numerically, not lexically
- L2b: ISO-8601 +03:00 / Z / z offsets normalize to exact UTC (Python 3.10+ safe)
- L3: UTF-8 BOM CSV headers load cleanly without KeyError/ValueError
- L4a: audit_cpcv_splits rejects negative index (-1) with ValueError
- L4b: audit_cpcv_splits rejects bool index (True/False) with ValueError
- L4c: audit_cpcv_splits rejects out-of-bounds index (99) with ValueError (not raw IndexError)
- L4d: generate_cpcv_splits rejects non-monotonic spans (prevents embargo_time early-break leak)
"""

from __future__ import annotations

import csv
import os
import random
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from leakspec.cpcv_embargo import LabelSpan, audit_cpcv_splits, generate_cpcv_splits
from leakspec.scanner import (
    _parse_iso_datetime,
    _time_sort_key,
    audit_csv_file,
    build_sarif_report,
    load_feature_store_csv,
)


def _write_csv(path: str, rows: list[list[object]], encoding: str = "utf-8") -> None:
    with open(path, "w", encoding=encoding, newline="") as f:
        csv.writer(f).writerows(rows)


class TestV271L1L4Regression(unittest.TestCase):
    def test_l1_non_monotonic_csv_fails_closed_with_sarif(self) -> None:
        rng = random.Random(27101)
        t0 = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
        rows: list[list[object]] = [["ts", "target_ret", "f1"]]
        ts_list = [(t0 + timedelta(hours=i)).strftime("%Y-%m-%dT%H:%M:%SZ") for i in range(120)]
        ts_list[30], ts_list[31] = ts_list[31], ts_list[30]
        for ts in ts_list:
            rows.append([ts, f"{rng.gauss(0, 1):.6f}", f"{rng.gauss(0, 1):.6f}"])
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "l1_non_mono.csv")
            _write_csv(p, rows)
            rep = audit_csv_file(p, target_col="target_ret", time_col="ts", enable_mv_kk=False)
            self.assertEqual(rep["store_verdict"], "LEAK_DETECTED")
            self.assertEqual(rep["exit_code_recommended"], 2)
            self.assertTrue(rep["timestamp_violation"])
            sarif = build_sarif_report(rep)
            rids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
            self.assertIn("LS-TIME-001", rids)

    def test_l2a_numeric_epoch_8_9_10_11_ordering(self) -> None:
        keys = [_time_sort_key(str(v)) for v in (8, 9, 10, 11)]
        self.assertEqual(keys, sorted(keys))
        self.assertLess(_time_sort_key("9"), _time_sort_key("10"))

    def test_l2b_iso8601_offset_and_lowercase_z_py310_safe(self) -> None:
        dt_upper = _parse_iso_datetime("2026-01-01T10:00:00Z")
        dt_lower = _parse_iso_datetime("2026-01-01T10:00:00z")
        self.assertIsNotNone(dt_upper)
        self.assertEqual(dt_upper, dt_lower)
        # 11:00+03:00 == 08:00Z < 10:00Z
        self.assertLess(
            _time_sort_key("2026-01-01T11:00:00+03:00"),
            _time_sort_key("2026-01-01T10:00:00Z"),
        )
        self.assertEqual(
            _time_sort_key("2026-01-01T13:00:00+03:00"),
            _time_sort_key("2026-01-01T10:00:00z"),
        )

    def test_l3_utf8_bom_header_loads_cleanly(self) -> None:
        rows: list[list[object]] = [
            ["ts", "target_ret", "f1"],
            ["8", "0.1", "0.2"],
            ["9", "0.2", "0.3"],
            ["10", "0.3", "0.4"],
            ["11", "0.4", "0.5"],
        ]
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "l3_bom.csv")
            _write_csv(p, rows, encoding="utf-8-sig")
            loaded = load_feature_store_csv(p, target_col="target_ret", time_col="ts")
            self.assertEqual(loaded["n_valid_rows"], 4)
            self.assertTrue(loaded["timestamp_monotonic"])
            self.assertEqual(loaded["non_monotonic_events"], 0)

    def test_l4a_l4b_l4c_audit_cpcv_splits_rejects_neg_bool_oob(self) -> None:
        spans = [LabelSpan(i, float(i), float(i + 2), float(i)) for i in range(20)]
        # L4a: negative index -1
        with self.assertRaises(ValueError):
            audit_cpcv_splits(spans, [([-1, 0, 1], [5, 6])])
        with self.assertRaises(ValueError):
            audit_cpcv_splits(spans, [([0, 1], [-1, 6])])
        # L4b: bool index True / False
        with self.assertRaises(ValueError):
            audit_cpcv_splits(spans, [([True, 2], [5, 6])])  # type: ignore[list-item]
        with self.assertRaises(ValueError):
            audit_cpcv_splits(spans, [([0, 1], [False, 6])])  # type: ignore[list-item]
        # L4c: out-of-bounds index 99 raises ValueError (never raw IndexError)
        with self.assertRaises(ValueError):
            audit_cpcv_splits(spans, [([0, 99], [5, 6])])
        with self.assertRaises(ValueError):
            audit_cpcv_splits(spans, [([0, 1], [5, 99])])

    def test_l4d_generate_cpcv_splits_rejects_non_monotonic_embargo_time_bypass(self) -> None:
        # Non-monotonic spans where early break on embargo_time would otherwise leak
        spans = [
            LabelSpan(0, 0.0, 2.0, 0.0),
            LabelSpan(1, 1.0, 3.0, 1.0),
            LabelSpan(2, 2.0, 4.0, 2.0),
            LabelSpan(3, 10.0, 12.0, 10.0),
            LabelSpan(4, 3.0, 5.0, 3.0),
            LabelSpan(5, 11.0, 13.0, 11.0),
        ]
        with self.assertRaisesRegex(ValueError, "Non-monotonic span ordering"):
            generate_cpcv_splits(spans, n_groups=3, n_test_groups=1, embargo_time=5.0)


if __name__ == "__main__":
    unittest.main()
