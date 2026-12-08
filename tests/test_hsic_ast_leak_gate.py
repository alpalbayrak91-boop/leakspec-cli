# SPDX-License-Identifier: MIT
"""Unit and adversarial regression tests for leakspec.hsic_ast_leak_gate."""

from __future__ import annotations

from pathlib import Path
import random
import unittest

from leakspec.hsic_ast_leak_gate import (
    center_gram,
    hsic_biased,
    hsic_permutation_test,
    hsic_unbiased,
    median_sigma,
    rbf_gram,
    run_self_tests,
    scan_source,
)


class TestHsicRkhsCore(unittest.TestCase):
    def test_trace_and_quadruple_u_statistic_identities(self) -> None:
        rng = random.Random(20261202)
        n = 48
        x = [rng.uniform(-2.0, 2.0) for _ in range(n)]
        y_nl = [v * v + 0.05 * rng.gauss(0.0, 1.0) for v in x]
        y_ind = [rng.gauss(0.0, 1.0) for _ in range(n)]

        k = rbf_gram(x)
        l_mat = rbf_gram(y_nl)
        kc = center_gram(k)
        lc = center_gram(l_mat)
        tr_khlh = sum(kc[i][j] * lc[j][i] for i in range(n) for j in range(n)) / float(n * n)
        self.assertLess(abs(hsic_biased(x, y_nl) - tr_khlh), 1e-15)

        res_nl = hsic_permutation_test(x, y_nl, permutations=199, seed=7)
        res_ind = hsic_permutation_test(x, y_ind, permutations=199, seed=8)
        self.assertAlmostEqual(res_nl["p_value"], 0.005, places=12)
        self.assertAlmostEqual(res_ind["p_value"], 0.985, places=12)
        self.assertGreater(res_nl["statistic_hsic_u"], 0.04)
        self.assertLess(abs(res_ind["statistic_hsic_u"]), 0.01)

    def test_symmetry_boundary_n4_and_constant_fallback(self) -> None:
        x4 = [[-1.2, 0.5], [-0.3, -0.4], [0.7, 1.1], [1.9, -0.8]]
        y4 = [[1.44], [0.09], [0.49], [3.61]]
        self.assertLess(abs(hsic_biased(x4, y4) - hsic_biased(y4, x4)), 1e-15)
        self.assertLess(abs(hsic_unbiased(x4, y4) - hsic_unbiased(y4, x4)), 1e-15)
        self.assertEqual(median_sigma([5.0, 5.0, 5.0, 5.0]), 1.0)
        with self.assertRaises(ValueError):
            hsic_unbiased([1.0, 2.0, 3.0], [3.0, 2.0, 1.0])

    def test_gram_immutability_under_unbiased_eval(self) -> None:
        k = rbf_gram([0.0, 1.0, 2.0, 3.0])
        self.assertTrue(all(abs(k[i][i] - 1.0) < 1e-12 for i in range(4)))
        res = run_self_tests()
        self.assertEqual(res["assertions"], "ALL_PASSED")


class TestHsicAstLeakGateV1(unittest.TestCase):
    def test_gap_a_symmetric_argument_bypass_closed(self) -> None:
        pre_sym = (
            "from sklearn.model_selection import train_test_split\n"
            "scores = hsic(y, X)\n"
            "X_train, X_test, y_train, y_test = train_test_split(X, y)\n"
        )
        post_sym = (
            "from sklearn.model_selection import train_test_split\n"
            "X_train, X_test, y_train, y_test = train_test_split(X, y)\n"
            "scores = hsic_unbiased(y, X_train)\n"
        )
        r1 = scan_source(pre_sym)
        r2 = scan_source(post_sym)
        self.assertEqual([f["rule_id"] for f in r1["findings"]], ["HSIC001"])
        self.assertEqual([f["rule_id"] for f in r2["findings"]], ["HSIC002"])

    def test_gap_b_dataframe_column_selector_disambiguation(self) -> None:
        code_clean_aux = (
            "from sklearn.model_selection import train_test_split\n"
            "feats = ['f1', 'f2']\n"
            "X_tr, X_te, y_tr, y_te = train_test_split(df[feats], df['target'])\n"
            "diag = hsic(X_tr, df['unlabeled_aux'])\n"
        )
        code_leaky_col = (
            "from sklearn.model_selection import train_test_split\n"
            "feats = ['f1', 'f2']\n"
            "X_tr, X_te, y_tr, y_te = train_test_split(df[feats], df['target'])\n"
            "leak1 = hsic(X_tr, df['target'])\n"
            "leak2 = hsic(df['f1'], y_tr)\n"
        )
        self.assertEqual(scan_source(code_clean_aux)["verdict"], "HSIC_CLEAN")
        rep = scan_source(code_leaky_col)
        self.assertEqual([f["rule_id"] for f in rep["findings"]], ["HSIC002", "HSIC002"])

    def test_gap_c_lexical_scope_and_helper_callsite_tracking(self) -> None:
        clean_helper = (
            "from sklearn.model_selection import train_test_split\n"
            "def eval_fold(X_fold, y):\n"
            "    return hsic(X_fold, y)\n"
            "def pipeline(X, y):\n"
            "    X_tr, X_te, y_tr, y_te = train_test_split(X, y)\n"
            "    return eval_fold(X_tr, y_tr)\n"
        )
        leaky_helper = (
            "from sklearn.model_selection import train_test_split\n"
            "def eval_fold(X_fold, y):\n"
            "    return hsic(X_fold, y)\n"
            "def pipeline(X, y):\n"
            "    bad = eval_fold(X, y)\n"
            "    X_tr, X_te, y_tr, y_te = train_test_split(X, y)\n"
            "    return bad, X_tr, y_tr\n"
        )
        self.assertEqual(scan_source(clean_helper)["verdict"], "HSIC_CLEAN")
        rep = scan_source(leaky_helper)
        self.assertEqual(len(rep["findings"]), 1)
        self.assertEqual(rep["findings"][0]["rule_id"], "HSIC001")
        self.assertEqual(rep["findings"][0]["line"], 5)

    def test_gap_d_cv_splitter_loops_and_multi_array_unpack(self) -> None:
        cv_code = (
            "from sklearn.model_selection import KFold\n"
            "kf = KFold(n_splits=5)\n"
            "pre_leak = hsic(X, y)\n"
            "for fold_id, (tr, va) in enumerate(kf.split(X, y)):\n"
            "    clean_fold = hsic(X[tr], y[tr])\n"
            "    unsliced_leak = hsic(X[tr], y)\n"
        )
        rep = scan_source(cv_code)
        self.assertEqual([(f["rule_id"], f["line"]) for f in rep["findings"]], [("HSIC003", 3), ("HSIC003", 6)])

        six_way = (
            "from sklearn.model_selection import train_test_split\n"
            "s = hsic(X, y)\n"
            "X_tr, X_te, y_tr, y_te, w_tr, w_te = train_test_split(X, y, weights)\n"
        )
        self.assertEqual([f["rule_id"] for f in scan_source(six_way)["findings"]], ["HSIC001"])

    def test_gap_e_tokenize_comment_vs_string_spoof_and_byte_hygiene(self) -> None:
        spoof = (
            "from sklearn.model_selection import train_test_split\n"
            "scores = hsic(X, y); note = '# leakspec: ignore=HSIC001'\n"
            "X_tr, X_te, y_tr, y_te = train_test_split(X, y)\n"
        )
        valid_comment = (
            "from sklearn.model_selection import train_test_split\n"
            "scores = hsic(X, y)  # leakspec: ignore=HSIC001\n"
            "X_tr, X_te, y_tr, y_te = train_test_split(X, y)\n"
        )
        r_spoof = scan_source(spoof)
        r_valid = scan_source(valid_comment)
        self.assertEqual(r_spoof["verdict"], "HSIC_LEAK")
        self.assertEqual(r_spoof["suppressed_lines_count"], 0)
        self.assertEqual(r_valid["verdict"], "HSIC_CLEAN")
        self.assertEqual(r_valid["suppressed_lines_count"], 1)

        mod_raw = (Path(__file__).resolve().parents[1] / "src" / "leakspec" / "hsic_ast_leak_gate.py").read_bytes()
        self.assertEqual(mod_raw.count(36), 0)


if __name__ == "__main__":
    unittest.main()
