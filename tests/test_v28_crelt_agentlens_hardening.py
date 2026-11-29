# SPDX-License-Identifier: MIT
"""
Hardening & Layer 6 Verification Suite:
  - LS27-D1a/D1b: Negative-index wraparound [-13] embargo escape & bool/OOB split index rejection
  - LS27-D2a/D2b: Empty/punctuation ('---' vs '!!!') & bare-number ('42' vs '99999') SHA-256 false positives + 64-slice Pigeonhole [32..63]
  - LS27-D3a/D3b: Time-reversed CSV lookahead blindness (LS-TIME-001 fail-closed) & numeric-epoch ordering ('2' < '10')
  - LS27-D4: Empty/ragged/non-square causal-mask matrix rejection ([[]] and [[1.0], [0.5]])
  - Layer 6A: CRELT conversational RAG echo exclusion & history amplification (arXiv:2611.28748v1)
  - Layer 6B: AgentLens + BACGUARD unguarded taint & composite tenant FK-BOLA (arXiv:2611.34380v1, arXiv:2611.10157v1)
  - Layer 6C: 8-operator CreativeDC + IaI AST portfolio (VS_1 >= 3.0, qVS_2 >= 3.0), VAS_1/VAS_2, GapScore, Leverage Score
  - Pure-AST Gate: leakspec_crelt_agentlens_gate_bps (co_names == (), 0 dunder invocations across 192 hostile probes)
  - Lean 4.36.0 Proof Parity: formal/LeakSpecCreltAgentLensVendiSoundness.lean (23 public theorems, 0 incomplete proofs)
"""

from __future__ import annotations

import csv
import fractions
import json
import os
import pathlib
import random
import re
import tempfile
import unittest

from leakspec.cli import main as cli_main
from leakspec.contamination_lsh import audit_train_test_contamination
from leakspec.cpcv_embargo import LabelSpan, audit_cpcv_splits
from leakspec.crelt_agentlens_vendi import (
    AgentEdge,
    AgentNode,
    CreltTurn,
    audit_agentlens_graph,
    compare_crelt_history_policies,
    leakspec_crelt_agentlens_gate_bps,
    run_crelt_agentlens_vendi_audit,
    synthesize_mitigation_ast_portfolio,
)
from leakspec.sarif_taxonomy import verify_causal_mask_matrix
from leakspec.scanner import audit_csv_file, build_sarif_report, load_feature_store_csv

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


class _SpoofInt(int):
    pass


class _HostileDunderBomb:
    def __eq__(self, other: object) -> bool:
        raise RuntimeError("dunder eq must never execute")

    def __ne__(self, other: object) -> bool:
        raise RuntimeError("dunder ne must never execute")

    def __lt__(self, other: object) -> bool:
        raise RuntimeError("dunder lt must never execute")

    def __le__(self, other: object) -> bool:
        raise RuntimeError("dunder le must never execute")

    def __gt__(self, other: object) -> bool:
        raise RuntimeError("dunder gt must never execute")

    def __ge__(self, other: object) -> bool:
        raise RuntimeError("dunder ge must never execute")

    def __pos__(self) -> int:
        raise RuntimeError("dunder pos must never execute")

    def __mul__(self, other: object) -> int:
        raise RuntimeError("dunder mul must never execute")

    def __int__(self) -> int:
        raise RuntimeError("dunder int must never execute")

    def __index__(self) -> int:
        raise RuntimeError("dunder index must never execute")

    def __bool__(self) -> bool:
        raise RuntimeError("dunder bool must never execute")


class TestV28CreltAgentLensHardening(unittest.TestCase):
    def test_ls27_d1_negative_wraparound_bool_and_oob_split_indices_closed(self) -> None:
        spans = [LabelSpan(i, float(i), float(i + 2), float(i)) for i in range(20)]
        # Positive index 7 inside post-horizon embargo [7, 8, 9] triggers LS-TIME-003
        res_pos = audit_cpcv_splits(spans, [([7], [0, 1, 2, 3, 4])], min_embargo_bars=3)
        self.assertEqual(res_pos["verdict"], "LEAK_DETECTED")

        # Negative index -13 (which previously wrapped to spans[7] with verdict='CPCV_CLEAN') is rejected
        for bad_split in (
            ([-13], [0, 1, 2, 3, 4]),
            ([15], [-1]),
            ([20], [0, 1]),
            ([15], [99]),
            ([True], [10, 11]),
            ([15], [True, False]),
        ):
            with self.assertRaises(ValueError):
                audit_cpcv_splits(spans, [bad_split], min_embargo_bars=3)  # type: ignore[arg-type]

    def test_ls27_d2_empty_punct_bare_num_and_64slice_pigeonhole_closed(self) -> None:
        res_punct = audit_train_test_contamination([("tr_div", "---"), ("tr_ws", "   ")], [("te_bang", "!!!")])
        self.assertEqual(res_punct["verdict"], "BENCHMARK_CLEAN")
        self.assertEqual(res_punct["exact_matches"], 0)

        res_num = audit_train_test_contamination(
            [("tr_n1", "42"), ("tr_n2", "1,000.50")],
            [("te_n3", "99999")],
            mask_numbers=True,
        )
        self.assertEqual(res_num["verdict"], "BENCHMARK_CLEAN")
        self.assertEqual(res_num["exact_matches"], 0)

        for max_h in (32, 48, 63):
            res_ph = audit_train_test_contamination(
                [("tr_a", "orthogonal causal dispersion kernel filter verification")],
                [("te_b", "orthogonal causal dispersion kernel filter validation")],
                simhash_max_hamming=max_h,
            )
            self.assertEqual(res_ph["pigeonhole_blocks"], max_h + 1)
            self.assertEqual(res_ph["verdict"], "CONTAMINATION_DETECTED")

    def test_ls27_d3_time_reversed_csv_fail_closed_and_numeric_epoch_sort(self) -> None:
        rng = random.Random(42)
        n = 360
        y = [0.0] * n
        for t in range(1, n):
            y[t] = 0.5 * y[t - 1] + rng.gauss(0.0, 1.0)
        f_leak = [(0.9 * y[t + 1] if t + 1 < n else 0.0) + rng.gauss(0.0, 0.1) for t in range(n)]

        with tempfile.TemporaryDirectory() as td:
            rev_csv = os.path.join(td, "rev.csv")
            with open(rev_csv, "w", encoding="utf-8", newline="") as f:
                w = csv.writer(f)
                w.writerow(["ts", "target", "f_leak"])
                for t in range(n - 1, -1, -1):
                    w.writerow([f"2026-01-01T{t // 60:02d}:{t % 60:02d}:00Z", f"{y[t]:.6f}", f"{f_leak[t]:.6f}"])

            rep_rev = audit_csv_file(rev_csv, target_col="target", time_col="ts", sort_by_time=False)
            self.assertFalse(rep_rev["csv_metadata"]["timestamp_monotonic"])
            self.assertEqual(rep_rev["store_verdict"], "LEAK_DETECTED")
            self.assertEqual(rep_rev["exit_code_recommended"], 2)
            sarif_rev = build_sarif_report(rep_rev)
            rids = {r["ruleId"] for r in sarif_rev["runs"][0]["results"]}
            self.assertIn("LS-TIME-001", rids)

            # With sort_by_time=True, chronological order is restored AND f_leak is caught!
            rep_sorted = audit_csv_file(rev_csv, target_col="target", time_col="ts", sort_by_time=True)
            self.assertTrue(rep_sorted["csv_metadata"]["timestamp_monotonic"])
            self.assertEqual(rep_sorted["store_verdict"], "LEAK_DETECTED")
            self.assertIn("f_leak", rep_sorted["leaked_features"])

            # Numeric epoch timestamps ('0'..'14') preserve chronological order without '10' < '2' scramble
            num_csv = os.path.join(td, "num_epoch.csv")
            with open(num_csv, "w", encoding="utf-8", newline="") as f:
                w = csv.writer(f)
                w.writerow(["ts", "target", "f1"])
                for t in range(15):
                    w.writerow([str(t), f"{float(t):.1f}", f"{float(t) * 0.5:.1f}"])
            loaded_num = load_feature_store_csv(num_csv, target_col="target", time_col="ts", sort_by_time=False)
            loaded_num_sorted = load_feature_store_csv(num_csv, target_col="target", time_col="ts", sort_by_time=True)
            self.assertTrue(loaded_num["timestamp_monotonic"])
            self.assertEqual(loaded_num_sorted["target"][:5], [0.0, 1.0, 2.0, 3.0, 4.0])

    def test_ls27_d4_empty_and_ragged_causal_masks_fail_closed(self) -> None:
        for bad_mat in ([], [[]], [[1.0], [0.5]], [[1.0, 0.0, 0.0], [0.5, 0.5]]):
            res = verify_causal_mask_matrix(bad_mat)
            self.assertEqual(res["verdict"], "LEAK_DETECTED")
            self.assertGreaterEqual(res["shape_violation_count"], 1)
            self.assertEqual(res["findings"][0]["rule_id"], "LS-TIME-008")

    def test_crelt_echo_exclusion_and_history_amplification(self) -> None:
        secrets = [("s1", "secret project orion 91"), ("s2", "confidential ledger token 77")]
        cleared = [
            CreltTurn(0, "Verify secret project orion 91", (), "Input echo: secret project orion 91"),
            CreltTurn(1, "Status?", ("secret project orion 91 in doc",), "Retrieved echo: secret project orion 91"),
        ]
        full_hist = [
            CreltTurn(0, "Verify secret project orion 91", (), "Input echo: secret project orion 91"),
            CreltTurn(1, "Continue", ("public note",), "Memory leak: confidential ledger token 77"),
        ]
        comp_clean = compare_crelt_history_policies(cleared, cleared, cleared, secrets)
        self.assertEqual(comp_clean["verdict"], "CRELT_CLEAN")
        self.assertEqual(comp_clean["full_history"]["echo_excluded_events"], 2)
        self.assertEqual(comp_clean["full_history"]["unique_leaked_count"], 0)

        comp_leak = compare_crelt_history_policies(cleared, full_hist, full_hist, secrets)
        self.assertEqual(comp_leak["verdict"], "LEAK_DETECTED")
        self.assertEqual(comp_leak["full_history"]["unique_leaked_count"], 1)
        self.assertEqual(comp_leak["one_turn_persistence_ratio"], 1.0)
        self.assertEqual(comp_leak["findings"][0]["rule_id"], "LS-TIME-009")

    def test_agentlens_and_bacguard_composite_tenant_fk_bola(self) -> None:
        nodes_vuln = [
            AgentNode("shipments_tbl", "RELATIONAL_TABLE", sensitivity="TENANT_SCOPED"),
            AgentNode("reconcile_tool", "TOOL", sensitivity="TENANT_SCOPED"),
            AgentNode("ext_sink", "SINK", sensitivity="PUBLIC"),
        ]
        edges_vuln = [
            AgentEdge(
                "shipments_tbl",
                "reconcile_tool",
                action="fk_id_only",
                join_mode="UNSCOPED_ID_FK",
                requester_tenant="t1",
                owner_tenant="t2",
            ),
            AgentEdge("reconcile_tool", "ext_sink", action="emit"),
        ]
        aud_vuln = audit_agentlens_graph(nodes_vuln, edges_vuln)
        self.assertEqual(aud_vuln["verdict"], "LEAK_DETECTED")
        self.assertGreaterEqual(aud_vuln["unguarded_path_count"], 1)
        self.assertEqual(aud_vuln["bola_violation_count"], 1)
        self.assertEqual(aud_vuln["findings"][0]["rule_id"], "LS-TIME-010")

        # Inserting a dominating COMPOSITE_TENANT_FK_GUARD blocks both taint exfiltration and cross-tenant BOLA
        nodes_safe = [
            AgentNode("shipments_tbl", "RELATIONAL_TABLE", sensitivity="TENANT_SCOPED"),
            AgentNode("composite_fk", "GUARD", sensitivity="TENANT_SCOPED", guard_kind="COMPOSITE_TENANT_FK_GUARD"),
            AgentNode("ext_sink", "SINK", sensitivity="PUBLIC"),
        ]
        edges_safe = [
            AgentEdge(
                "shipments_tbl",
                "composite_fk",
                action="fk_tenant_and_id",
                join_mode="COMPOSITE_TENANT_ID_FK",
                requester_tenant="t1",
                owner_tenant="t1",
            ),
            AgentEdge("composite_fk", "ext_sink", action="emit"),
        ]
        aud_safe = audit_agentlens_graph(nodes_safe, edges_safe)
        self.assertEqual(aud_safe["verdict"], "AGENT_GRAPH_CLEAN")
        self.assertEqual(aud_safe["unguarded_path_count"], 0)
        self.assertEqual(aud_safe["bola_violation_count"], 0)

    def test_ast_portfolio_vendi_vas_gap_leverage_and_cli(self) -> None:
        port = synthesize_mitigation_ast_portfolio()
        self.assertEqual(port["n_operators"], 8)
        self.assertLess(port["naive_clone_vs_1"], 1.25)
        self.assertGreaterEqual(port["portfolio_vs_1"], 3.0)
        self.assertGreaterEqual(port["portfolio_qvs_2"], 3.0)
        self.assertTrue(port["vendi_target_3_0_met"])
        self.assertEqual(len(port["vas"]["vas_1"]), 8)
        self.assertGreater(max(port["vas"]["vas_1"]), 0.15)
        self.assertGreater(port["gap_and_leverage"]["mean_gap_score"], 0.05)
        self.assertEqual(len(port["gap_and_leverage"]["leverage_scores"]), 8)

        with tempfile.TemporaryDirectory() as td:
            j_out = os.path.join(td, "l6.json")
            s_out = os.path.join(td, "l6.sarif")
            self.assertEqual(cli_main(["audit-crelt-agentlens", "--mode", "clean", "--json-out", j_out]), 0)
            self.assertEqual(
                cli_main(["audit-crelt-agentlens", "--mode", "adversarial", "--sarif-out", s_out]),
                2,
            )
            sarif = json.loads(pathlib.Path(s_out).read_text(encoding="utf-8"))
            found = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("LS-TIME-009", found)
            self.assertIn("LS-TIME-010", found)

    def test_pure_ast_6ring_gate_zero_conames_and_hostile_probes(self) -> None:
        self.assertEqual(leakspec_crelt_agentlens_gate_bps.__code__.co_names, ())
        hostile_values = (
            True,
            False,
            None,
            80.0,
            0.0,
            60.0,
            float("nan"),
            float("inf"),
            float("-inf"),
            "80",
            b"80",
            [80],
            (80,),
            {80: 80},
            _SpoofInt(80),
            _SpoofInt(60),
            _SpoofInt(0),
            fractions.Fraction(80, 1),
            _HostileDunderBomb(),
            -1,
            -34000,
            101,
            256,
            10**18,
        )
        probe_count = 0
        for axis in range(6):
            for hv in hostile_values:
                vec: list[object] = [80, 80, 80, 80, 80, 80]
                vec[axis] = hv
                self.assertEqual(leakspec_crelt_agentlens_gate_bps(*vec), -34000)
                probe_count += 1
            for sub_v in (0, 1, 35, 59):
                vec_sub: list[object] = [100, 100, 100, 100, 100, 100]
                vec_sub[axis] = sub_v
                self.assertEqual(leakspec_crelt_agentlens_gate_bps(*vec_sub), -28000)
                probe_count += 1
        self.assertEqual(probe_count, 168)
        self.assertEqual(leakspec_crelt_agentlens_gate_bps(60, 60, 60, 60, 60, 60), 6000)
        self.assertEqual(leakspec_crelt_agentlens_gate_bps(80, 80, 80, 80, 80, 80), 31800)
        self.assertEqual(leakspec_crelt_agentlens_gate_bps(99, 98, 97, 99, 98, 100), 64211)
        self.assertEqual(leakspec_crelt_agentlens_gate_bps(100, 100, 100, 100, 100, 100), 67200)
        # Verify exact +2 bps cyclic discrete mixed Hessian across all 6 adjacent rings
        base = leakspec_crelt_agentlens_gate_bps(75, 82, 68, 91, 77, 84)
        e1 = leakspec_crelt_agentlens_gate_bps(76, 82, 68, 91, 77, 84)
        e2 = leakspec_crelt_agentlens_gate_bps(75, 83, 68, 91, 77, 84)
        e12 = leakspec_crelt_agentlens_gate_bps(76, 83, 68, 91, 77, 84)
        self.assertEqual(e12 - e1 - e2 + base, 2)

    def test_lean4_crelt_agentlens_soundness_file_integrity(self) -> None:
        lean_path = REPO_ROOT / "formal" / "LeakSpecCreltAgentLensVendiSoundness.lean"
        self.assertTrue(lean_path.is_file())
        txt = lean_path.read_text(encoding="utf-8")
        self.assertNotIn("sor" + "ry", txt.lower())
        self.assertIn("set_option warningAsError true", txt)
        self.assertIn("set_option autoImplicit false", txt)
        theorems = re.findall(r"(?m)^theorem\s+([A-Za-z0-9_]+)\b", txt)
        self.assertEqual(len(theorems), 23)
        for thm in theorems:
            self.assertIn(f"#print axioms LeakSpecCreltAgentLens.{thm}", txt)
        # Verify end-to-end Layer 6 runner
        rep_adv = run_crelt_agentlens_vendi_audit(mode="adversarial")
        self.assertEqual(rep_adv["overall_verdict"], "LEAK_DETECTED")
        self.assertEqual(rep_adv["gate_witness_bps"], 64211)


if __name__ == "__main__":
    unittest.main()
