# SPDX-License-Identifier: MIT
"""Hardening regression tests for LeakSpec AST Lookahead Guard (inline split, aliases, positional fillna, make_union)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = str(REPO_ROOT / "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from leakspec.ast_lookahead_guard import scan_python_source_for_lookahead


class TestAstLookaheadHardening(unittest.TestCase):
    def _rule_ids(self, source: str, label: str) -> list[str]:
        return [str(h["rule_id"]) for h in scan_python_source_for_lookahead(source, file_label=label)]

    def test_inline_fit_transform_inside_train_test_split(self) -> None:
        src = (
            "from sklearn.preprocessing import StandardScaler\n"
            "from sklearn.model_selection import train_test_split\n"
            "X_tr, X_te, y_tr, y_te = train_test_split(StandardScaler().fit_transform(X), y)\n"
        )
        self.assertIn("LS-AST-004", self._rule_ids(src, "inline.py"))

    def test_inline_aliased_fit_transform_inside_aliased_split(self) -> None:
        src = (
            "from sklearn.preprocessing import StandardScaler as SS\n"
            "from sklearn.model_selection import train_test_split as tts\n"
            "X_tr, X_te, y_tr, y_te = tts(SS().fit_transform(X), y)\n"
        )
        self.assertIn("LS-AST-004", self._rule_ids(src, "inline_alias.py"))

    def test_make_pipeline_and_make_union_presplit(self) -> None:
        src = (
            "from sklearn.pipeline import make_pipeline, make_union\n"
            "from sklearn.preprocessing import StandardScaler\n"
            "from sklearn.model_selection import train_test_split\n"
            "pipe = make_pipeline(make_union(StandardScaler()))\n"
            "X_all = pipe.fit_transform(X)\n"
            "X_tr, X_te = train_test_split(X_all)\n"
        )
        self.assertIn("LS-AST-004", self._rule_ids(src, "pipe.py"))

    def test_import_alias_evasion_detected(self) -> None:
        src = (
            "from sklearn.preprocessing import StandardScaler as SS\n"
            "from sklearn.model_selection import train_test_split as tts\n"
            "sc = SS()\n"
            "X_s = sc.fit_transform(X)\n"
            "X_tr, X_te = tts(X_s)\n"
        )
        self.assertIn("LS-AST-004", self._rule_ids(src, "alias.py"))

    def test_aliased_merge_asof_forward_detected(self) -> None:
        src = (
            "from pandas import merge_asof as ma\n"
            "m = ma(a, b, on='t', direction='forward')\n"
        )
        self.assertIn("LS-AST-006", self._rule_ids(src, "alias_asof.py"))

    def test_string_literal_ignore_spoofing_does_not_suppress(self) -> None:
        src = 'y = df["# leakspec:ignore"].shift(-1)\n'
        self.assertIn("LS-AST-001", self._rule_ids(src, "spoof.py"))

    def test_positional_fillna_bfill_and_folded_var_detected(self) -> None:
        src_lit = 'df2 = df.fillna(None, "bfill")\n'
        src_var = 'm = "back" + "fill"\ndf2 = df.fillna(None, m)\n'
        self.assertIn("LS-AST-003", self._rule_ids(src_lit, "pos_bfill.py"))
        self.assertIn("LS-AST-003", self._rule_ids(src_var, "pos_bfill_var.py"))

    def test_positional_fillna_ffill_benign_zero_fp(self) -> None:
        src = 'df2 = df.fillna(None, "ffill")\ndf3 = df.fillna(0)\n'
        self.assertEqual(self._rule_ids(src, "pos_ffill.py"), [])


if __name__ == "__main__":
    unittest.main()
