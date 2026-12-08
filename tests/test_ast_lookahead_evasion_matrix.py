# SPDX-License-Identifier: MIT
"""Adversarial evasion and benign-control regression matrix for LeakSpec AST Lookahead Guard."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = str(REPO_ROOT / "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from leakspec.ast_lookahead_guard import (
    AST_LEAK_RULES,
    build_ast_sarif_report,
    scan_python_source_for_lookahead,
)


class TestAstLookaheadEvasionMatrix(unittest.TestCase):
    """28-case matrix: 17 real lookahead/pre-split evasions + 10 benign controls + SARIF v2.1.0 LS-AST-006 parity."""

    def _rule_ids(self, source: str) -> list[str]:
        findings = scan_python_source_for_lookahead(source)
        return [str(f["rule_id"]) for f in findings]

    def test_e01_variable_shift_negative(self) -> None:
        src = "k = -1\ndf['y'] = df['x'].shift(k)\n"
        self.assertIn("LS-AST-001", self._rule_ids(src))

    def test_e02_arithmetic_shift_zero_minus_one(self) -> None:
        src = "df['y'] = df['x'].shift(0 - 1)\n"
        self.assertIn("LS-AST-001", self._rule_ids(src))

    def test_e03_arithmetic_diff_neg_two_times_one(self) -> None:
        src = "df['y'] = df['x'].diff(-2 * 1)\n"
        self.assertIn("LS-AST-005", self._rule_ids(src))

    def test_e04_arithmetic_pct_change_one_minus_three(self) -> None:
        src = "df['y'] = df['x'].pct_change(1 - 3)\n"
        self.assertIn("LS-AST-005", self._rule_ids(src))

    def test_e05_kwargs_literal_rolling_center_true(self) -> None:
        src = "df['m'] = df['x'].rolling(5, **{'center': True}).mean()\n"
        self.assertIn("LS-AST-002", self._rule_ids(src))

    def test_e06_kwargs_var_rolling_center_true(self) -> None:
        src = "cfg = {'center': True}\ndf['m'] = df['x'].rolling(5, **cfg).mean()\n"
        self.assertIn("LS-AST-002", self._rule_ids(src))

    def test_e07_kwargs_fillna_bfill(self) -> None:
        src = "df['x'] = df['x'].fillna(**{'method': 'bfill'})\n"
        self.assertIn("LS-AST-003", self._rule_ids(src))

    def test_e08_variable_fillna_backfill(self) -> None:
        src = "m = 'backfill'\ndf['x'] = df['x'].fillna(method=m)\n"
        self.assertIn("LS-AST-003", self._rule_ids(src))

    def test_e09_kwargs_interpolate_limit_direction_both(self) -> None:
        src = "df['x'] = df['x'].interpolate(**{'limit_direction': 'both'})\n"
        self.assertIn("LS-AST-003", self._rule_ids(src))

    def test_e10_getattr_shift_negative(self) -> None:
        src = "y = getattr(df, 'shift')(-1)\n"
        self.assertIn("LS-AST-001", self._rule_ids(src))

    def test_e11_getattr_bfill(self) -> None:
        src = "y = getattr(df, 'bfill')()\n"
        self.assertIn("LS-AST-003", self._rule_ids(src))

    def test_e12_merge_asof_direction_forward(self) -> None:
        src = "m = pd.merge_asof(a, b, on='t', direction='forward')\n"
        self.assertIn("LS-AST-006", self._rule_ids(src))

    def test_e13_merge_asof_direction_nearest(self) -> None:
        src = "m = pd.merge_asof(a, b, on='t', direction='nearest')\n"
        self.assertIn("LS-AST-006", self._rule_ids(src))

    def test_e14_merge_asof_kwargs_direction_forward(self) -> None:
        src = "m = pd.merge_asof(a, b, on='t', **{'direction': 'forward'})\n"
        self.assertIn("LS-AST-006", self._rule_ids(src))

    def test_e15_make_pipeline_fit_transform_presplit(self) -> None:
        src = (
            "X_s = make_pipeline(StandardScaler()).fit_transform(X)\n"
            "X_tr, X_te, y_tr, y_te = train_test_split(X_s, y)\n"
        )
        self.assertIn("LS-AST-004", self._rule_ids(src))

    def test_e16_scaler_fit_transform_keyword_x_presplit(self) -> None:
        src = (
            "scaler = StandardScaler()\n"
            "X_s = scaler.fit_transform(X=X)\n"
            "X_tr, X_te, y_tr, y_te = train_test_split(X_s, y)\n"
        )
        self.assertIn("LS-AST-004", self._rule_ids(src))

    def test_e17_string_literal_ignore_spoofing(self) -> None:
        src = "s = '# leakspec:ignore'; df['y'] = df['x'].shift(-1)\n"
        self.assertIn("LS-AST-001", self._rule_ids(src))

    def test_b01_shift_positive_causal(self) -> None:
        self.assertEqual(self._rule_ids("df['lag1'] = df['x'].shift(1)\n"), [])

    def test_b02_shift_zero_identity(self) -> None:
        self.assertEqual(self._rule_ids("df['same'] = df['x'].shift(0)\n"), [])

    def test_b03_diff_positive_causal(self) -> None:
        self.assertEqual(self._rule_ids("df['d1'] = df['x'].diff(1)\n"), [])

    def test_b04_rolling_center_false(self) -> None:
        self.assertEqual(self._rule_ids("df['m'] = df['x'].rolling(5, center=False).mean()\n"), [])

    def test_b05_merge_asof_direction_backward(self) -> None:
        self.assertEqual(self._rule_ids("m = pd.merge_asof(a, b, on='t', direction='backward')\n"), [])

    def test_b06_post_split_pipeline_fit_transform(self) -> None:
        src = (
            "X_tr, X_te, y_tr, y_te = train_test_split(X, y)\n"
            "pipe = Pipeline([('s', StandardScaler())])\n"
            "X_tr_s = pipe.fit_transform(X_tr)\n"
            "X_te_s = pipe.transform(X_te)\n"
        )
        self.assertEqual(self._rule_ids(src), [])

    def test_b07_real_inline_ignore_comment(self) -> None:
        self.assertEqual(self._rule_ids("df['y'] = df['x'].shift(-1)  # leakspec:ignore\n"), [])

    def test_b08_nested_function_scope_isolation(self) -> None:
        src = (
            "def outer(X, y):\n"
            "    def helper(X):\n"
            "        return StandardScaler().fit_transform(X)\n"
            "    X_tr, X_te, y_tr, y_te = train_test_split(X, y)\n"
            "    return helper(X_tr), X_te\n"
        )
        self.assertEqual(self._rule_ids(src), [])

    def test_b09_syntax_error_resilience(self) -> None:
        self.assertEqual(self._rule_ids("def broken(:\n    df.shift(-1)\n"), [])

    def test_b10_disjoint_var_fit_and_split(self) -> None:
        src = (
            "scaler = StandardScaler()\n"
            "A_s = scaler.fit_transform(A)\n"
            "X_tr, X_te, y_tr, y_te = train_test_split(X, y)\n"
        )
        self.assertEqual(self._rule_ids(src), [])

    def test_sarif_driver_has_all_six_rules(self) -> None:
        findings = scan_python_source_for_lookahead("m = pd.merge_asof(a, b, on='t', direction='forward')\n")
        sarif = build_ast_sarif_report({"findings": findings, "findings_count": len(findings), "verdict": "AST_LOOKAHEAD_DETECTED"})
        driver_rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(AST_LEAK_RULES), 6)
        self.assertEqual(len(driver_rules), 6)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "LS-AST-006")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleIndex"], 5)


if __name__ == "__main__":
    unittest.main()
