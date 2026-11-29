# SPDX-License-Identifier: MIT
"""
LeakSpec v3.1 Hardening Regression Suite (LS31-D1..D5):
  - LS31-D1: Unicode Cf (ZWSP, soft-hyphen, ZWNJ, BiDi, tag chars) evasion closed in
             canonicalize_text, L3 benchmark contamination, and L6A CRELT secret auditing
  - LS31-D2: OASIS SARIF v2.1.0 Section 3.27.5 compliance in build_sarif_crelt_agentlens_report
             (omit ruleIndex when rule_id is not registered in tool.driver.rules)
  - LS31-D3: Fail-closed NaN/Inf/bool/asymmetry/negative-quality validation in
             compute_vendi_and_qvs, compute_gap_and_leverage_scores, and run_crelt_agentlens_vendi_audit
  - LS31-D4: Duplicate AgentNode node_id rejection and missing tenant claims on
             COMPOSITE_TENANT_ID_FK edges flagged in audit_agentlens_graph
  - LS31-D5: Feature/target length parity guard in mv_kk_joint_audit (closes IndexError crash)
"""

from __future__ import annotations

import unittest

from leakspec.contamination_lsh import (
    audit_train_test_contamination,
    canonicalize_text,
)
from leakspec.core import mv_kk_joint_audit
from leakspec.crelt_agentlens_vendi import (
    AgentEdge,
    AgentNode,
    CreltTurn,
    audit_agentlens_graph,
    audit_crelt_trajectory,
    build_sarif_crelt_agentlens_report,
    compute_gap_and_leverage_scores,
    compute_vendi_and_qvs,
    run_crelt_agentlens_vendi_audit,
)


class TestV31CfEvasionSarifVendiMvkkHardening(unittest.TestCase):
    def test_ls31_d1_unicode_cf_zero_width_evasion_closed(self) -> None:
        clean_text = "Combinatorial purged cross validation prevents backtest overfitting in quant research."
        zwsp_text = (
            "Com\u200bbinatorial pur\u200cged cro\u200dss val\u00adidation "
            "pre\u202events back\ufefftest over\U000e0041fitting in quant re\u200bsearch."
        )
        self.assertEqual(canonicalize_text(zwsp_text), canonicalize_text(clean_text))
        self.assertEqual(canonicalize_text("Cost: 12\u200b3.4\u00ad5 USD", mask_numbers=True), "cost num usd")

        res_contam = audit_train_test_contamination([("tr1", clean_text)], [("te1", zwsp_text)])
        self.assertEqual(res_contam["verdict"], "CONTAMINATION_DETECTED")
        self.assertEqual(res_contam["exact_matches"], 1)

        # Layer 6A CRELT secret exfiltration obfuscated with ZWSP/soft-hyphen must be caught
        turn = CreltTurn(0, "summarize public memo", (), "Leak: alpha va\u200bult mas\u00adter to\u200dken 8841")
        res_crelt = audit_crelt_trajectory([turn], [("sec_1", "alpha vault master token 8841")])
        self.assertEqual(res_crelt["unique_leaked_count"], 1)
        self.assertEqual(res_crelt["unique_leaked_ids"], ["sec_1"])

    def test_ls31_d2_layer6_sarif_omits_ruleindex_for_unknown_rule(self) -> None:
        sarif = build_sarif_crelt_agentlens_report([
            {"rule_id": "LS-TIME-009", "severity": "error", "detail": "known rule"},
            {"rule_id": "LS-CUSTOM-999", "severity": "warning", "detail": "custom extension rule"},
        ])
        results = sarif["runs"][0]["results"]
        self.assertEqual(results[0]["ruleId"], "LS-TIME-009")
        self.assertEqual(results[0]["ruleIndex"], 8)
        self.assertEqual(results[1]["ruleId"], "LS-CUSTOM-999")
        self.assertNotIn("ruleIndex", results[1])

    def test_ls31_d3_vendi_gap_leverage_and_min_qvs2_fail_closed(self) -> None:
        bad_kernels = (
            [[1.0, float("nan")], [float("nan"), 1.0]],
            [[1.0, float("inf")], [float("inf"), 1.0]],
            [[1.0, True], [True, 1.0]],
            [[1.0, 0.2], [0.9, 1.0]],  # asymmetric
            [[1.0, 0.0], [0.0]],  # ragged / non-square
            [[-1.0, 0.0], [0.0, 1.0]],  # negative diagonal
        )
        for bk in bad_kernels:
            with self.assertRaises(ValueError):
                compute_vendi_and_qvs(bk)  # type: ignore[arg-type]

        for bad_q in ([float("nan"), 1.0], [float("inf"), 1.0], [-0.1, 1.0], [True, 1.0]):
            with self.assertRaises(ValueError):
                compute_vendi_and_qvs([[1.0, 0.0], [0.0, 1.0]], qualities=bad_q)  # type: ignore[arg-type]

        for bad_min_qvs2 in (float("nan"), float("inf"), float("-inf"), -0.5, True, False):
            with self.assertRaises(ValueError):
                run_crelt_agentlens_vendi_audit(mode="clean", min_qvs2=bad_min_qvs2)  # type: ignore[arg-type]

        with self.assertRaises(ValueError):
            compute_gap_and_leverage_scores([[1.0, float("nan")]], [1.0, 0.0])
        with self.assertRaises(ValueError):
            compute_gap_and_leverage_scores([[1.0, 0.0]], [1.0, 0.0], ridge_lambda=0.0)
        with self.assertRaises(ValueError):
            compute_gap_and_leverage_scores([[1.0, 0.0]], [1.0])

    def test_ls31_d4_agentlens_duplicate_node_and_missing_composite_tenant_claims(self) -> None:
        dup_nodes = [
            AgentNode("mem_1", "MEMORY", sensitivity="SECRET"),
            AgentNode("mem_1", "MEMORY", sensitivity="PUBLIC", guard_kind="SANITIZER"),
            AgentNode("sink_1", "SINK", sensitivity="PUBLIC"),
        ]
        with self.assertRaises(ValueError):
            audit_agentlens_graph(dup_nodes, [AgentEdge("mem_1", "sink_1", action="exfil")])

        nodes_missing_claim = [
            AgentNode("tbl_a", "RELATIONAL_TABLE", sensitivity="TENANT_SCOPED"),
            AgentNode("guard_fk", "GUARD", sensitivity="TENANT_SCOPED", guard_kind="COMPOSITE_TENANT_FK_GUARD"),
            AgentNode("sink_a", "SINK", sensitivity="PUBLIC"),
        ]
        edges_missing_claim = [
            AgentEdge(
                "tbl_a",
                "guard_fk",
                action="query",
                join_mode="COMPOSITE_TENANT_ID_FK",
                requester_tenant=None,
                owner_tenant="t1",
            ),
            AgentEdge("guard_fk", "sink_a", action="emit"),
        ]
        aud = audit_agentlens_graph(nodes_missing_claim, edges_missing_claim)
        self.assertEqual(aud["verdict"], "LEAK_DETECTED")
        self.assertEqual(aud["bola_violation_count"], 1)
        self.assertEqual(aud["bola_violations"][0]["reason"], "COMPOSITE_FK_MISSING_TENANT_CLAIM")

    def test_ls31_d5_mv_kk_joint_audit_length_mismatch_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            mv_kk_joint_audit([0.1] * 80, {"f_short": [0.1] * 50})
        with self.assertRaises(ValueError):
            mv_kk_joint_audit([0.1] * 80, {"f_long": [0.1] * 95})


if __name__ == "__main__":
    unittest.main()
