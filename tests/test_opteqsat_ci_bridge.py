# SPDX-License-Identifier: MIT
"""Verifier-first tests for LeakSpec-OptEqSat v2.0.0 CI Bridge (LSCI-V2-D1..D6) and llms.txt hygiene."""
from __future__ import annotations

import ast
import dis
import json
from pathlib import Path
import unittest

from leakspec.opteqsat_ci_bridge import (
    DEFAULT_ORTHOGONAL_OPERATORS_V2,
    VilleBettingMartingaleMonitorV2,
    audit_alpess_subadditivity_and_veron_quorum_v2,
    audit_purged_embargoed_walk_forward_v2,
    compute_orthogonal_ast_dual_vendi_v2,
    export_joint_multi_run_sarif_v210_v2,
    proofgate_lsci_v20_hardened_gate_bps,
    run_joint_leakspec_opteqsat_v20_pipeline,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
TEST_HMAC_KEY = b"0123456789abcdef0123456789abcdef"


class TestOptEqSatCIBridgeV20(unittest.TestCase):
    def test_01_d1_empty_bundle_and_martingale_strict_types(self) -> None:
        r_empty = run_joint_leakspec_opteqsat_v20_pipeline(
            {"splits": [], "alpess_rows": [], "martingale_obs_bps": [], "ast_candidates": []},
            hmac_key=TEST_HMAC_KEY,
        )
        self.assertEqual(r_empty["verdict"], "REJECT")
        self.assertEqual(r_empty["gate_score_bps"], -26000)
        with self.assertRaises(ValueError):
            VilleBettingMartingaleMonitorV2(mu0_bps=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            VilleBettingMartingaleMonitorV2(stake_bps=10000)
        with self.assertRaises(ValueError):
            VilleBettingMartingaleMonitorV2().update_bps(1500.5)  # type: ignore[arg-type]

    def test_02_d2_walk_forward_empty_oob_and_bool_rejected(self) -> None:
        self.assertEqual(audit_purged_embargoed_walk_forward_v2(n_samples=100, splits=[])["verdict"], "REJECT")
        self.assertEqual(audit_purged_embargoed_walk_forward_v2(n_samples=100, splits=[([-10, 999], [500])])["verdict"], "REJECT")
        self.assertEqual(audit_purged_embargoed_walk_forward_v2(n_samples=100, splits=[([0, 1], [])])["verdict"], "REJECT")
        self.assertEqual(audit_purged_embargoed_walk_forward_v2(n_samples=100, splits=[([], [10, 11])])["verdict"], "REJECT")
        self.assertEqual(audit_purged_embargoed_walk_forward_v2(n_samples=100, splits=[([True, False], [10])])["verdict"], "REJECT")

    def test_03_d3_alpess_empty_negative_bool_and_underbill_rejected(self) -> None:
        self.assertEqual(audit_alpess_subadditivity_and_veron_quorum_v2([])["verdict"], "REJECT")
        neg_row = [{"mesafe_km": "50.0", "kaset_sayisi_k": 3, "taban_fiyat_usd": "-10.00", "km_birim_usd": "-2.00", "dahil_km": "50.0", "toplam_fiyat_usd": "-100.00"}]
        self.assertEqual(audit_alpess_subadditivity_and_veron_quorum_v2(neg_row)["verdict"], "REJECT")
        bool_row = [{"mesafe_km": True, "kaset_sayisi_k": 3, "taban_fiyat_usd": "60.00", "km_birim_usd": "1.20", "dahil_km": "50.0", "toplam_fiyat_usd": "60.00"}]
        self.assertEqual(audit_alpess_subadditivity_and_veron_quorum_v2(bool_row)["verdict"], "REJECT")
        underbill = [{"mesafe_km": "500.0", "kaset_sayisi_k": 3, "taban_fiyat_usd": "60.00", "km_birim_usd": "1.20", "dahil_km": "50.0", "toplam_fiyat_usd": "0.01"}]
        res = audit_alpess_subadditivity_and_veron_quorum_v2(underbill)
        self.assertEqual(res["verdict"], "REJECT")
        self.assertEqual(res["tariff_parity_violations"], 1)

    def test_04_d4_vendi_nan_sybil_and_syntax_error_rejected(self) -> None:
        v_nan = compute_orthogonal_ast_dual_vendi_v2(DEFAULT_ORTHOGONAL_OPERATORS_V2, qualities=[float("nan")] * 6)
        self.assertEqual(v_nan["verdict"], "REJECT")
        clones = list(DEFAULT_ORTHOGONAL_OPERATORS_V2) + [DEFAULT_ORTHOGONAL_OPERATORS_V2[0]]
        v_clone = compute_orthogonal_ast_dual_vendi_v2(clones)
        self.assertEqual(v_clone["verdict"], "REJECT")
        v_syn = compute_orthogonal_ast_dual_vendi_v2(["def broken(:", "def ok(x):\n    return x\n"])
        self.assertEqual(v_syn["verdict"], "REJECT")

    def test_05_d5_sarif_uri_traversal_blocked_and_nonempty_on_reject(self) -> None:
        r_fail = run_joint_leakspec_opteqsat_v20_pipeline(
            {"alpess_rows": [{"mesafe_km": "500.0", "kaset_sayisi_k": 3, "taban_fiyat_usd": "60.00", "km_birim_usd": "1.20", "dahil_km": "50.0", "toplam_fiyat_usd": "0.01"}]},
            hmac_key=TEST_HMAC_KEY,
        )
        self.assertEqual(r_fail["verdict"], "REJECT")
        for bad_uri in ("../../etc/passwd", "..\\..\\etc\\passwd", "file:///etc/passwd", "a/b\x00c", "https://evil.com/x"):
            sarif = export_joint_multi_run_sarif_v210_v2(r_fail, artifact_uri=bad_uri)
            self.assertGreaterEqual(len(sarif["runs"][1]["results"]), 1)
            self.assertEqual(
                sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                "INVALID_SARIF_URI_BLOCKED",
            )
            self.assertNotIn(36, json.dumps(sarif).encode("utf-8"))

    def test_06_d6_merkle_input_binding_short_key_and_zero_dunder_5ring_gate(self) -> None:
        r_short = run_joint_leakspec_opteqsat_v20_pipeline(
            {"lean_source": "theorem a1 (n : Nat) : n = n := rfl\n"},
            hmac_key=b"short",
            require_explicit_key=True,
        )
        self.assertEqual(r_short["verdict"], "REJECT")

        r1 = run_joint_leakspec_opteqsat_v20_pipeline(
            {"lean_source": "theorem a1 (n : Nat) : n = n := rfl\n"},
            hmac_key=TEST_HMAC_KEY,
            require_explicit_key=True,
        )
        r2 = run_joint_leakspec_opteqsat_v20_pipeline(
            {"lean_source": "theorem b2 (x : Nat) : x + 0 = x := Nat.add_zero x\n"},
            hmac_key=TEST_HMAC_KEY,
            require_explicit_key=True,
        )
        self.assertEqual(r1["verdict"], "ACCEPT")
        self.assertEqual(r2["verdict"], "ACCEPT")
        self.assertNotEqual(r1["rfc6962_merkle_root"], r2["rfc6962_merkle_root"])
        self.assertTrue(r1["rfc6962_all_5_inclusions_verified"] and r1["rfc6962_consistency_2_to_5_verified"])

        fn = proofgate_lsci_v20_hardened_gate_bps
        self.assertEqual(fn.__code__.co_names, ())
        self.assertNotIn("BINARY_SUBSCR", [ins.opname for ins in dis.get_instructions(fn)])
        hits = [0]

        class EvilInt(int):
            def __eq__(self, o: object) -> bool:
                hits[0] += 1
                return True

            def __lt__(self, o: object) -> bool:
                hits[0] += 1
                return False

        self.assertEqual(fn(EvilInt(80), 80, 80, 80, 80), -30000)
        self.assertEqual(hits[0], 0)
        self.assertEqual(fn(60, 60, 60, 60, 60), 5200)
        self.assertEqual(fn(80, 80, 80, 80, 80), 26200)
        self.assertEqual(fn(99, 98, 99, 98, 99), 52908)
        self.assertEqual(fn(100, 100, 100, 100, 100), 55200)

    def test_07_opt_o_zero_assert_and_zero_chr36(self) -> None:
        mod_path = REPO_ROOT / "src" / "leakspec" / "opteqsat_ci_bridge.py"
        raw = mod_path.read_text(encoding="utf-8")
        self.assertNotIn(36, raw.encode("utf-8"))
        self.assertIn("SPDX-License-Identifier: MIT", raw)
        tree = ast.parse(raw)
        assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        self.assertEqual(len(assert_nodes), 0, "Module must not use ast.Assert (unsafe under python3 -O)")

    def test_08_llms_txt_and_citation_discoverability(self) -> None:
        llms = (REPO_ROOT / "llms.txt").read_text(encoding="utf-8")
        cit = (REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8")
        self.assertNotIn(36, llms.encode("utf-8"))
        self.assertIn("Alp Albayrak", llms)
        self.assertIn("0009-0008-9737-4477", llms)
        self.assertIn("src/leakspec/opteqsat_ci_bridge.py", llms)
        self.assertIn("formal/ProofGateLeakSpecOptEqSatV20Soundness.lean", llms)
        self.assertIn("0009-0008-9737-4477", cit)
        for forbidden in ("Claude", "Gemini", "GPT", "DeepSeek", "Kimi", "Grok"):
            self.assertNotIn(forbidden, llms)
            self.assertNotIn(forbidden, cit)


    def test_09_lean_ci_execution_fail_closed_and_deterministic_receipt(self) -> None:
        from leakspec.opteqsat_ci_bridge import (
            audit_lean_ci_execution,
            emit_deterministic_receipt_json,
            run_joint_leakspec_opteqsat_v20_pipeline,
        )

        clean_src = "set_option autoImplicit false\ntheorem t1 : 1 = 1 := rfl\n#print axioms t1\n"
        clean_out = "'t1' does not depend on any axioms\n"
        ok = audit_lean_ci_execution(
            lean_source=clean_src,
            lean_stdout=clean_out,
            lean_stderr="",
            exit_code=0,
            timed_out=False,
            expected_theorems=["t1"],
            required_artifacts={"soundness.lean": clean_src},
        )
        self.assertEqual(ok["verdict"], "ACCEPT")
        self.assertEqual(ok["verified_theorem_count"], 1)

        for label, kwargs in (
            ("sorryAx", dict(lean_source=clean_src, lean_stdout="'t1' depends on axioms: [propext, sorryAx]\n", exit_code=0, timed_out=False)),
            ("ofReduceBool", dict(lean_source=clean_src, lean_stdout="'t1' depends on axioms: [Lean.ofReduceBool]\n", exit_code=0, timed_out=False)),
            ("custom_axiom", dict(lean_source=clean_src, lean_stdout="'t1' depends on axioms: [CustomUnsafeAx]\n", exit_code=0, timed_out=False)),
            ("timeout", dict(lean_source=clean_src, lean_stdout=clean_out, exit_code=0, timed_out=True)),
            ("nonzero_rc", dict(lean_source=clean_src, lean_stdout=clean_out, exit_code=1, timed_out=False)),
            ("stderr_nonempty", dict(lean_source=clean_src, lean_stdout=clean_out, lean_stderr="warning", exit_code=0, timed_out=False)),
            ("missing_artifact", dict(lean_source=clean_src, lean_stdout=clean_out, exit_code=0, timed_out=False, required_artifacts={"soundness.lean": None})),
            ("missing_theorem", dict(lean_source=clean_src, lean_stdout=clean_out, exit_code=0, timed_out=False, expected_theorems=["t1", "t2"])),
        ):
            with self.subTest(case=label):
                res = audit_lean_ci_execution(**kwargs)
                self.assertEqual(res["verdict"], "REJECT", f"{label} must be REJECT")

        r1 = run_joint_leakspec_opteqsat_v20_pipeline({"splits": [], "alpess_rows": [], "martingale_obs_bps": [], "ast_candidates": []})
        r2 = run_joint_leakspec_opteqsat_v20_pipeline({"splits": [], "alpess_rows": [], "martingale_obs_bps": [], "ast_candidates": []})
        self.assertEqual(r1["verdict"], "REJECT")
        j1 = emit_deterministic_receipt_json(r1)
        j2 = emit_deterministic_receipt_json(r2)
        self.assertEqual(j1, j2)
        self.assertIn("receipt_sha256", j1)

if __name__ == "__main__":
    unittest.main(verbosity=2)
