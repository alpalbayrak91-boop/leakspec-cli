# SPDX-License-Identifier: MIT
"""Regression suite for LS29-D1 (UTF-8 BOM CSV header) and LS29-D2 (ISO-8601 UTC/tz/fractional ordering)."""

from __future__ import annotations

import csv
import math
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

from leakspec.scanner import _time_sort_key, audit_csv_file, load_feature_store_csv


def _write_csv(path: Path, rows: list[list[object]], encoding: str = "utf-8") -> None:
    with open(path, "w", encoding=encoding, newline="") as f:
        writer = csv.writer(f)
        writer.writerows(rows)


def test_ls29_d1_utf8_bom_csv_loads_and_audits_cleanly(tmp_path: Path) -> None:
    """LS29-D1: Excel/Pandas UTF-8 BOM CSV must not corrupt the first header column (e.g. '\ufeffts')."""
    rng = random.Random(20261129)
    csv_path = tmp_path / "bom_store.csv"
    t0 = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
    rows: list[list[object]] = [["ts", "target_ret", "f1_causal"]]
    prev = 0.0
    for i in range(180):
        ts = (t0 + timedelta(hours=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        val = 0.5 * prev + rng.gauss(0.0, 1.0)
        rows.append([ts, f"{val:.6f}", f"{prev:.6f}"])
        prev = val
    _write_csv(csv_path, rows, encoding="utf-8-sig")
    assert csv_path.read_bytes().startswith(b"\xef\xbb\xbf")

    loaded = load_feature_store_csv(str(csv_path), target_col="target_ret", time_col="ts")
    assert loaded["n_valid_rows"] == 180
    assert loaded["timestamp_monotonic"] is True
    assert loaded["non_monotonic_events"] == 0

    rep = audit_csv_file(str(csv_path), target_col="target_ret", time_col="ts", enable_mv_kk=False)
    assert rep["csv_metadata"]["timestamp_monotonic"] is True
    assert rep["csv_metadata"]["n_valid_rows"] == 180


def test_ls29_d2_iso8601_timezone_inversion_caught_fail_closed(tmp_path: Path) -> None:
    """LS29-D2a: 11:00+03:00 (08:00Z) after 10:00Z is a 2-hour backwards jump and must trigger LS-TIME-001."""
    k_10z = _time_sort_key("2026-01-01T10:00:00Z")
    k_11p3 = _time_sort_key("2026-01-01T11:00:00+03:00")  # 08:00:00Z
    assert k_11p3 < k_10z

    rng = random.Random(20261129)
    csv_path = tmp_path / "tz_inversion.csv"
    rows: list[list[object]] = [["ts", "target_ret", "f1"]]
    base = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
    for i in range(120):
        if i == 60:
            # True UTC is 2026-01-03T10:00:00Z, inject 2026-01-03T11:00:00+03:00 (= 08:00:00Z)
            ts_s = "2026-01-03T11:00:00+03:00"
        else:
            ts_s = (base + timedelta(hours=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows.append([ts_s, f"{rng.gauss(0, 1):.6f}", f"{rng.gauss(0, 1):.6f}"])
    _write_csv(csv_path, rows)

    rep = audit_csv_file(str(csv_path), target_col="target_ret", time_col="ts", enable_mv_kk=False)
    assert rep["csv_metadata"]["timestamp_monotonic"] is False
    assert rep["csv_metadata"]["non_monotonic_events"] >= 1
    assert rep["store_verdict"] == "LEAK_DETECTED"
    assert rep["exit_code_recommended"] == 2
    assert any(tf["rule_id"] == "LS-TIME-001" for tf in rep.get("temporal_findings", []))


def test_ls29_d2_iso8601_fractional_seconds_zero_false_positive(tmp_path: Path) -> None:
    """LS29-D2b: 10:00:00Z -> 10:00:00.500Z -> 10:00:01Z is strictly increasing (no lexical '.' < 'Z' FP)."""
    k0 = _time_sort_key("2026-01-01T10:00:00Z")
    k1 = _time_sort_key("2026-01-01T10:00:00.500Z")
    k2 = _time_sort_key("2026-01-01T10:00:00.750000+00:00")
    k3 = _time_sort_key("2026-01-01T10:00:01Z")
    assert k0 < k1 < k2 < k3

    csv_path = tmp_path / "frac_sec.csv"
    rows: list[list[object]] = [
        ["ts", "target_ret", "f1"],
        ["2026-01-01T10:00:00Z", "0.1", "0.2"],
        ["2026-01-01T10:00:00.500Z", "0.2", "0.3"],
        ["2026-01-01T10:00:00.750000+00:00", "0.3", "0.4"],
        ["2026-01-01T10:00:01Z", "0.4", "0.5"],
    ]
    _write_csv(csv_path, rows)
    loaded = load_feature_store_csv(str(csv_path), target_col="target_ret", time_col="ts")
    assert loaded["timestamp_monotonic"] is True
    assert loaded["non_monotonic_events"] == 0


def test_ls29_d2_sort_by_time_reorders_mixed_timezones_and_numeric_epochs(tmp_path: Path) -> None:
    """sort_by_time=True orders mixed UTC/+03:00/-05:00/fractional ISO timestamps chronologically, and numeric epochs numerically."""
    assert _time_sort_key("2") < _time_sort_key("10")
    assert _time_sort_key("1700000000.25") < _time_sort_key("1700000000.5")

    csv_path = tmp_path / "mixed_tz.csv"
    rows: list[list[object]] = [
        ["ts", "target_ret", "f1"],
        ["2026-01-01T10:00:00Z", "3.0", "0.3"],          # 10:00Z
        ["2026-01-01T11:00:00+03:00", "1.0", "0.1"],     # 08:00Z
        ["2026-01-01T04:00:00.250-05:00", "2.0", "0.2"], # 09:00:00.250Z
        ["2026-01-01T10:00:00.500Z", "4.0", "0.4"],      # 10:00:00.500Z
    ]
    _write_csv(csv_path, rows)
    loaded = load_feature_store_csv(str(csv_path), target_col="target_ret", time_col="ts", sort_by_time=True)
    assert loaded["timestamp_monotonic"] is True
    assert loaded["target"] == [1.0, 2.0, 3.0, 4.0]
