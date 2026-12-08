# SPDX-License-Identifier: MIT
"""End-to-end CLI tests for --help, small-input execution, determinism, and malformed-input exit code 1."""

from __future__ import annotations

import csv
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = str(REPO_ROOT / "src")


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


def _write_small_sample_csv(path: Path, *, leaky: bool, n_rows: int = 120, seed: int = 20261201) -> None:
    rng = random.Random(seed)
    y = [0.0] * n_rows
    for t in range(1, n_rows):
        y[t] = 0.72 * y[t - 1] + rng.gauss(0.0, 1.0)
    f_causal_lag1 = [(0.55 * y[t - 1] if t >= 1 else 0.0) + rng.gauss(0.0, 0.7) for t in range(n_rows)]
    ema = 0.0
    f_causal_ema = []
    for v in y:
        ema = 0.3 * v + 0.7 * ema
        f_causal_ema.append(ema + rng.gauss(0.0, 0.5))
    if leaky:
        f_second = [(0.75 * y[t + 1] if t + 1 < n_rows else 0.0) + rng.gauss(0.0, 0.25) for t in range(n_rows)]
        second_name = "f_future_leak"
    else:
        f_second = f_causal_ema
        second_name = "f_causal_ema"

    t0 = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ts", "target_ret", "f_causal_lag1", second_name])
        for i in range(n_rows):
            ts = (t0 + timedelta(hours=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
            w.writerow([ts, f"{y[i]:.8f}", f"{f_causal_lag1[i]:.8f}", f"{f_second[i]:.8f}"])


class TestCliE2EDeterminism(unittest.TestCase):
    def test_cli_help_module_and_cli_entry(self) -> None:
        for entry in (["leakspec", "--help"], ["leakspec.cli", "--help"]):
            proc = _run_cli(entry)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            for cmd in (
                "scan",
                "benchmark",
                "cpcv-bench",
                "audit-v25",
                "audit-v27",
                "audit-crelt-agentlens",
                "emit-lean",
                "init-ci",
            ):
                self.assertIn(cmd, proc.stdout)

    def test_cli_scan_small_clean_csv_e2e_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            csv_path = tmp / "clean_small.csv"
            _write_small_sample_csv(csv_path, leaky=False, n_rows=100, seed=20261201)
            j1, s1 = tmp / "r1.json", tmp / "r1.sarif"
            j2, s2 = tmp / "r2.json", tmp / "r2.sarif"

            base_args = [
                "leakspec",
                "scan",
                "--csv",
                str(csv_path),
                "--target-col",
                "target_ret",
                "--time-col",
                "ts",
                "--alpha",
                "0.01",
            ]
            p1 = _run_cli(base_args + ["--json-out", str(j1), "--sarif-out", str(s1)])
            p2 = _run_cli(base_args + ["--json-out", str(j2), "--sarif-out", str(s2)])

            self.assertEqual(p1.returncode, 0, msg=p1.stderr)
            self.assertEqual(p2.returncode, 0, msg=p2.stderr)
            self.assertEqual(p1.stdout, p2.stdout)
            self.assertEqual(j1.read_bytes(), j2.read_bytes())
            self.assertEqual(s1.read_bytes(), s2.read_bytes())

            rep = json.loads(j1.read_text(encoding="utf-8"))
            sarif = json.loads(s1.read_text(encoding="utf-8"))
            self.assertEqual(rep["store_verdict"], "CAUSAL_CLEAN")
            self.assertEqual(rep["leaked_features"], [])
            self.assertEqual(len(rep["receipt_sha256"]), 64)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"], [])

    def test_cli_scan_small_leaky_csv_e2e_exit_2_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            csv_path = tmp / "leaky_small.csv"
            _write_small_sample_csv(csv_path, leaky=True, n_rows=120, seed=20261201)
            j1, s1 = tmp / "l1.json", tmp / "l1.sarif"
            j2, s2 = tmp / "l2.json", tmp / "l2.sarif"

            base_args = [
                "leakspec",
                "scan",
                "--csv",
                str(csv_path),
                "--target-col",
                "target_ret",
                "--time-col",
                "ts",
                "--alpha",
                "0.01",
            ]
            p1 = _run_cli(base_args + ["--json-out", str(j1), "--sarif-out", str(s1)])
            p2 = _run_cli(base_args + ["--json-out", str(j2), "--sarif-out", str(s2)])

            self.assertEqual(p1.returncode, 2, msg=p1.stderr)
            self.assertEqual(p2.returncode, 2, msg=p2.stderr)
            self.assertEqual(p1.stdout, p2.stdout)
            self.assertEqual(j1.read_bytes(), j2.read_bytes())
            self.assertEqual(s1.read_bytes(), s2.read_bytes())

            rep = json.loads(j1.read_text(encoding="utf-8"))
            sarif = json.loads(s1.read_text(encoding="utf-8"))
            self.assertEqual(rep["store_verdict"], "LEAK_DETECTED")
            self.assertIn("f_future_leak", rep["leaked_features"])
            rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("LEAKSPEC-KK-UNIVARIATE", rule_ids)

    def test_cli_scan_malformed_inputs_return_exit_1_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            missing_csv = tmp / "does_not_exist.csv"
            dup_hdr_csv = tmp / "dup_header.csv"
            dup_hdr_csv.write_text("ts,target_ret,f1,f1\n1,0.1,0.2,0.3\n", encoding="utf-8")
            valid_csv = tmp / "valid.csv"
            _write_small_sample_csv(valid_csv, leaky=False, n_rows=80, seed=20261202)

            cases = [
                (
                    ["leakspec", "scan", "--csv", str(missing_csv), "--target-col", "target_ret"],
                    "FileNotFoundError",
                ),
                (
                    ["leakspec", "scan", "--csv", str(valid_csv), "--target-col", "missing_col"],
                    "ValueError",
                ),
                (
                    ["leakspec", "scan", "--csv", str(dup_hdr_csv), "--target-col", "target_ret"],
                    "ValueError",
                ),
                (
                    ["leakspec", "scan", "--csv", str(valid_csv), "--target-col", "target_ret", "--alpha", "1.5"],
                    "ValueError",
                ),
            ]
            for argv, expected_err_type in cases:
                proc = _run_cli(argv)
                self.assertEqual(proc.returncode, 1, msg=f"argv={argv} stderr={proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)
                payload = json.loads(proc.stderr)
                self.assertEqual(payload["status"], "CLI_INPUT_ERROR")
                self.assertEqual(payload["exit_code"], 1)
                self.assertEqual(payload["error_type"], expected_err_type)


if __name__ == "__main__":
    unittest.main()
