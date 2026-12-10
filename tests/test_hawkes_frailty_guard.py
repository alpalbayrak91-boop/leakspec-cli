# SPDX-License-Identifier: MIT
"""Unit tests for leakspec.hawkes_frailty_guard and formal Lean soundness companion."""

from __future__ import annotations

import math
from pathlib import Path
import re
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from leakspec.hawkes_frailty_guard import (  # noqa: E402
    conditional_uniform_permutation_audit,
    effective_branching_ratio,
    fit_frailty_hawkes_fixed_beta,
    fit_gamma_poisson,
    fit_hawkes_em_fixed_beta,
    ll_frailty_hawkes,
    ll_gamma_poisson,
    ll_hawkes_bruteforce,
    ll_hawkes_ozaki,
    ll_poisson,
    map_to_active_risk_time,
    profile_hawkes_vs_frailty,
    three_event_trigger_causal_arrow,
    validate_series,
)


class HawkesFrailtyGuardTests(unittest.TestCase):
    def test_validate_series_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            validate_series([])
        with self.assertRaises(TypeError):
            validate_series([([1.0], True)])  # type: ignore[list-item]
        with self.assertRaises(ValueError):
            validate_series([([1.0], 0.0)])
        with self.assertRaises(ValueError):
            validate_series([([0.0], 10.0)])
        with self.assertRaises(ValueError):
            validate_series([([12.0], 10.0)])
        with self.assertRaises(TypeError):
            validate_series([([False], 10.0)])  # type: ignore[list-item]

    def test_active_risk_time_merges_intervals_and_conserves_terminal_events(self) -> None:
        events = [-4.0, 10.0, 40.0, 90.0]
        intervals = [(20.0, 35.0), (-4.0, 6.0), (10.0, 25.0), (90.0, 100.0)]
        mapped, active_h = map_to_active_risk_time(events, intervals, horizon=100.0)
        self.assertEqual(len(mapped), 3)
        self.assertAlmostEqual(mapped[0], 4.0, places=9)
        self.assertAlmostEqual(mapped[1], 9.0, places=9)
        self.assertAlmostEqual(mapped[2], 59.0, places=9)
        self.assertAlmostEqual(active_h, 59.0, places=9)
        cleaned = validate_series([(mapped, active_h)])
        self.assertEqual(len(cleaned[0][0]), 3)

    def test_effective_branching_ratio_continuous_at_beta_zero_yule_limit(self) -> None:
        alpha = 0.004
        horizon = 180.0
        yule_val = effective_branching_ratio(alpha, 0.0, horizon)
        near_zero = effective_branching_ratio(alpha, 1e-9, horizon)
        self.assertAlmostEqual(yule_val, alpha * horizon, places=12)
        self.assertAlmostEqual(near_zero, yule_val, places=6)
        self.assertLess(effective_branching_ratio(alpha, 0.05, 30.0), effective_branching_ratio(alpha, 0.05, 180.0))

    def test_three_event_causal_arrow_exact_identity(self) -> None:
        diff_pos = three_event_trigger_causal_arrow(mu=2, alpha=3, x1=5, x2=2)
        self.assertEqual(diff_pos, 2 * 9 * 10 * 3)
        self.assertGreater(diff_pos, 0)
        self.assertEqual(three_event_trigger_causal_arrow(mu=4, alpha=5, x1=3, x2=3), 0)
        self.assertLess(three_event_trigger_causal_arrow(mu=2, alpha=3, x1=2, x2=5), 0)

    def test_ozaki_matches_bruteforce_to_1e11_across_positive_and_zero_beta(self) -> None:
        series = [
            ([4.0, 9.5, 11.0, 48.0, 120.0], 180.0),
            ([], 165.0),
            ([30.0, 31.2, 95.0], 150.0),
        ]
        for beta in (1.0 / 7.0, 1.0 / 30.0, 1.0 / 180.0, 0.0):
            ll_oz = ll_hawkes_ozaki(series, mu=0.012, alpha=0.015, beta=beta)
            ll_bf = ll_hawkes_bruteforce(series, mu=0.012, alpha=0.015, beta=beta)
            self.assertAlmostEqual(ll_oz, ll_bf, places=11)

    def test_frailty_hawkes_converges_to_standard_hawkes_at_large_shape_k(self) -> None:
        series = [([5.0, 12.0, 60.0], 120.0), ([], 120.0), ([22.0], 100.0)]
        ll_std = ll_hawkes_ozaki(series, mu=0.015, alpha=0.02, beta=0.05)
        ll_large_k = ll_frailty_hawkes(series, mu=0.015, alpha=0.02, beta=0.05, k=1e7)
        self.assertAlmostEqual(ll_std, ll_large_k, places=4)

    def test_frailty_hawkes_reduces_to_gamma_poisson_at_alpha_zero(self) -> None:
        series = [([10.0, 30.0, 70.0], 100.0), ([], 100.0), ([], 100.0), ([55.0], 100.0)]
        ll_gp = ll_gamma_poisson(series, mu=0.01, k=0.85)
        ll_fh0 = ll_frailty_hawkes(series, mu=0.01, alpha=0.0, beta=0.05, k=0.85)
        self.assertAlmostEqual(ll_gp, ll_fh0, places=11)

    def test_phantom_contagion_detected_on_pure_frailty_with_refractory_gaps(self) -> None:
        series = [([], 160.0) for _ in range(45)]
        for offset in (0.0, 3.0, 6.0, 9.0, 12.0):
            series.append(([12.0 + offset, 52.0 + offset, 92.0 + offset, 132.0 + offset], 160.0))
        ll0, _ = ll_poisson(series)
        ll_f, _, _ = fit_gamma_poisson(series)
        _, _, ll_h = fit_hawkes_em_fixed_beta(series, beta=1.0 / 30.0)
        ll_fh, _, _, _ = fit_frailty_hawkes_fixed_beta(series, beta=1.0 / 30.0)
        lrt_h0 = 2.0 * (ll_h - ll0)
        lrt_fh_vs_f = max(0.0, 2.0 * (ll_fh - ll_f))
        self.assertGreater(lrt_h0, 8.0)
        self.assertLess(lrt_fh_vs_f, 0.25)
        audit = conditional_uniform_permutation_audit(
            series,
            tau_days=30.0,
            short_gap_threshold=30.0,
            n_perm=80,
            seed=42,
        )
        self.assertGreater(audit.permutation_p_lrt, 0.90)
        self.assertEqual(audit.short_gap_count, 0)
        self.assertEqual(audit.regime_classification, "PHANTOM_CONTAGION_WITH_REFRACTORY_REPULSION")

    def test_genuine_short_lag_contagion_detected_by_permutation_audit(self) -> None:
        series = [
            ([20.0, 22.0, 24.5], 200.0),
            ([55.0, 57.0, 59.0], 200.0),
            ([110.0, 111.5, 114.0], 200.0),
            ([80.0, 82.0], 200.0),
        ] + [([], 200.0) for _ in range(16)]
        audit = conditional_uniform_permutation_audit(
            series,
            tau_days=14.0,
            short_gap_threshold=14.0,
            n_perm=80,
            seed=7,
        )
        self.assertLessEqual(audit.permutation_p_lrt, 0.05)
        self.assertLessEqual(audit.permutation_p_short_gap, 0.05)
        self.assertEqual(audit.regime_classification, "GENUINE_SHORT_LAG_CONTAGION")

    def test_time_reversal_detects_late_stage_yule_acceleration(self) -> None:
        series = [
            ([168.0, 186.0, 197.0], 200.0),
            ([165.0, 184.0, 195.0], 200.0),
            ([172.0, 189.0, 198.0], 200.0),
            ([162.0, 185.0, 196.0], 200.0),
            ([170.0, 188.0, 197.5], 200.0),
            ([166.0, 183.0, 194.5], 200.0),
        ]
        audit = conditional_uniform_permutation_audit(
            series,
            tau_days=float("inf"),
            short_gap_threshold=30.0,
            n_perm=80,
            seed=99,
        )
        self.assertGreater(audit.observed_lrt, 10.0)
        self.assertAlmostEqual(audit.time_reversed_lrt, 0.0, places=5)
        self.assertGreater(audit.causal_arrow_delta_lrt, 10.0)
        self.assertEqual(audit.regime_classification, "CUMULATIVE_YULE_DRIFT")

    def test_profile_hawkes_vs_frailty_grid_consistency(self) -> None:
        series = [([10.0, 14.0, 90.0], 180.0), ([45.0, 49.0], 180.0), ([], 180.0), ([], 180.0)]
        rows = profile_hawkes_vs_frailty(series, taus_days=(14.0, 60.0, float("inf")), eval_horizon=180.0)
        self.assertEqual(len(rows), 3)
        self.assertTrue(math.isfinite(rows[0].eta_effective_horizon))
        self.assertTrue(math.isinf(rows[2].eta_asymptotic) or rows[2].alpha_hawkes == 0.0)
        for row in rows:
            self.assertGreaterEqual(row.lrt_hawkes_vs_poisson, 0.0)
            self.assertGreaterEqual(row.lrt_frailty_hawkes_vs_frailty, 0.0)

    def test_lean_formal_module_hygiene_and_theorem_count(self) -> None:
        lean_path = REPO_ROOT / "formal" / "HawkesImmunoFiniteHorizonSoundness.lean"
        self.assertTrue(lean_path.is_file(), f"Missing formal proof file: {lean_path}")
        raw = lean_path.read_bytes()
        self.assertEqual(raw.count(36), 0)
        text = raw.decode("utf-8")
        self.assertTrue(text.startswith("-- SPDX-License-Identifier: MIT"))
        self.assertIsNone(re.search(r"\bsorry\b", text))
        self.assertIsNone(re.search(r"\bdecide\b", text))
        theorems = re.findall(r"^theorem\s+(T\d+_[A-Za-z0-9_]+)", text, flags=re.MULTILINE)
        self.assertGreaterEqual(len(theorems), 12)


if __name__ == "__main__":
    unittest.main()
