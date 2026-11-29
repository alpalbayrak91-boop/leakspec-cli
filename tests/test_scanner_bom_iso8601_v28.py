# SPDX-License-Identifier: MIT
"""Regression tests for LS29-D1 (UTF-8 BOM CSV header) and LS29-D2
(ISO-8601 UTC timezone inversion, fractional seconds, and mixed tz-aware/naive fail-closed).
IS-KONU9-LEAKSPEC-SCANNER-V28-BOM-ISO8601-20261129.
"""

from __future__ import annotations

import csv
import os
import pathlib
import random
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from leakspec.scanner import (
    _time_sort_key,
    audit_csv_file,
    build_sarif_report,
    load_feature_store_csv,
)


def _write_series_csv(path: str, timestamps: list[str], bom: bool = False, seed: int = 20261129) -> None:
    rng = random.Random(seed)
    n = len(timestamps)
    target = [rng.gauss(0.0, 1.0) for _ in range(n)]
    f1 = [0.3 * (target[i - 1] if i > 0 else 0.0) + rng.gauss(0.0, 0.8) for i in range(n)]
    enc = "utf-8-sig" if bom else "utf-8"
    with open(path, "w", encoding=enc, newline="") as f:
        w = csv.writer(f)
        w.writerow(["ts", "target_ret", "f1"])
        for i in range(n):
            w.writerow([timestamps[i], f"{target[i]:.6f}", f"{f1[i]:.6f}"])


class TestScannerBomAndIso8601V28(unittest.TestCase):
    def test_ls29_d1_utf8_bom_csv_loads_and_audits_cleanly(self) -> None:
        t0 = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
        ts = [(t0 + timedelta(hours=i)).strftime("%Y-%m-%dT%H:%M:%SZ") for i in range(180)]
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "bom_clean.csv")
            _write_series_csv(csv_path, ts, bom=True)
            raw_head = pathlib.Path(csv_path).read_bytes()[:3]
            self.assertEqual(raw_head, b"\xef\xbb\xbf")

            loaded = load_feature_store_csv(csv_path, target_col="target_ret", time_col="ts")
            self.assertEqual(loaded["time_col"], "ts")
            self.assertEqual(loaded["n_valid_rows"], 180)
            self.assertTrue(loaded["timestamp_monotonic"])
            self.assertFalse(loaded["mixed_timestamp_formats"])

            rep = audit_csv_file(csv_path, target_col="target_ret", time_col="ts", alpha=0.01)
            self.assertEqual(rep["csv_metadata"]["timestamp_monotonic"], True)
            self.assertNotIn("timestamp_violation", rep)

    def test_ls29_d2_timezone_inversion_caught_by_ls_time_001(self) -> None:
        # 2026-01-01T11:00:00+03:00 == 08:00:00Z, strictly earlier than 10:00:00Z
        self.assertLess(
            _time_sort_key("2026-01-01T11:00:00+03:00"),
            _time_sort_key("2026-01-01T10:00:00Z"),
        )
        t0 = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
        ts = [(t0 + timedelta(hours=i)).strftime("%Y-%m-%dT%H:%M:%SZ") for i in range(180)]
        # Inject timezone inversion at row 11 (10:00Z followed by 11:00+03:00 = 08:00Z)
        ts[10] = "2026-01-01T10:00:00Z"
        ts[11] = "2026-01-01T11:00:00+03:00"
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "tz_inversion.csv")
            _write_series_csv(csv_path, ts, bom=False)
            rep = audit_csv_file(csv_path, target_col="target_ret", time_col="ts", alpha=0.01)
            self.assertEqual(rep["store_verdict"], "LEAK_DETECTED")
            self.assertEqual(rep["exit_code_recommended"], 2)
            self.assertTrue(rep["timestamp_violation"])
            self.assertFalse(rep["csv_metadata"]["timestamp_monotonic"])
            self.assertGreaterEqual(rep["csv_metadata"]["non_monotonic_events"], 1)
            sarif = build_sarif_report(rep)
            rids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
            self.assertIn("LS-TIME-001", rids)

            # With sort_by_time=True, UTC ordering resolves cleanly
            loaded_sorted = load_feature_store_csv(
                csv_path, target_col="target_ret", time_col="ts", sort_by_time=True
            )
            self.assertTrue(loaded_sorted["timestamp_monotonic"])
            self.assertEqual(loaded_sorted["non_monotonic_events"], 0)

    def test_ls29_d2_fractional_seconds_and_offset_equivalence_zero_fp(self) -> None:
        # .500Z is strictly AFTER Z ('.' < 'Z' lexical bug must not fire FP)
        self.assertLess(
            _time_sort_key("2026-01-01T10:00:00Z"),
            _time_sort_key("2026-01-01T10:00:00.500Z"),
        )
        # Equivalent UTC instant across different offsets
        self.assertEqual(
            _time_sort_key("2026-01-01T10:00:00Z"),
            _time_sort_key("2026-01-01T13:00:00+03:00"),
        )
        t0 = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
        ts: list[str] = []
        for i in range(180):
            cur = t0 + timedelta(seconds=i)
            if i % 2 == 0:
                ts.append(cur.strftime("%Y-%m-%dT%H:%M:%SZ"))
            else:
                ts.append(cur.strftime("%Y-%m-%dT%H:%M:%S.500Z"))
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "frac_sec.csv")
            _write_series_csv(csv_path, ts, bom=True)
            loaded = load_feature_store_csv(csv_path, target_col="target_ret", time_col="ts")
            self.assertTrue(loaded["timestamp_monotonic"])
            self.assertEqual(loaded["non_monotonic_events"], 0)

    def test_ls29_d2_mixed_aware_and_naive_iso_fails_closed(self) -> None:
        t0 = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
        ts = [(t0 + timedelta(hours=i)).strftime("%Y-%m-%dT%H:%M:%SZ") for i in range(180)]
        ts[5] = "2026-01-01T06:00:00"  # naive mixed into UTC-aware stream
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "mixed_tz.csv")
            _write_series_csv(csv_path, ts, bom=False)
            rep = audit_csv_file(csv_path, target_col="target_ret", time_col="ts", alpha=0.01)
            self.assertEqual(rep["store_verdict"], "LEAK_DETECTED")
            self.assertEqual(rep["exit_code_recommended"], 2)
            self.assertTrue(rep["csv_metadata"]["mixed_timestamp_formats"])
            self.assertFalse(rep["csv_metadata"]["timestamp_monotonic"])

    def test_numeric_epoch_ordering_preserved(self) -> None:
        self.assertLess(_time_sort_key("2"), _time_sort_key("10"))
        self.assertLess(_time_sort_key("1700000000.25"), _time_sort_key("1700000000.75"))

    def test_kural3_zero_ascii36(self) -> None:
        root = pathlib.Path(__file__).resolve().parents[1]
        for rel in ("src/leakspec/scanner.py", "tests/test_scanner_bom_iso8601_v28.py"):
            raw = (root / rel).read_bytes()
            self.assertEqual(raw.count(36), 0, f"ASCII-36 byte in {rel}")


if __name__ == "__main__":
    unittest.main()
