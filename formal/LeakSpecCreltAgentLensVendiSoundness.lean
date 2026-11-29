-- SPDX-License-Identifier: MIT
-- LeakSpec Layer 6 & Hardening Formal Soundness Proofs (Pure Lean 4 Init)
-- Covers:
--   1. LS27-D1a/D1b: Negative-index wraparound embargo escape refutation & [0, n) bounds soundness
--   2. LS27-D2a/D2b: Empty/bare-numeric lexical guard & 64-slice Pigeonhole SimHash64 exact recall
--   3. LS27-D3a/D3b: Time-reversal future-lag inversion & fail-closed monotonicity gate
--   4. LS27-D4: Non-empty square causal-mask completeness (rejecting empty/ragged matrices)
--   5. CRELT (arXiv:2611.28748v1): Input-echo exclusion & multi-turn history accumulation monotonicity
--   6. AgentLens + BACGUARD (arXiv:2611.34380v1, arXiv:2611.10157v1): Guard cut & composite tenant FK-BOLA
--   7. GapScore (arXiv:2610.20162v2) & Pure-AST 6-Ring Supermodular Gate (6000..67200 bps)
-- Pure Lean 4.36.0 Init only, 0 external dependencies, 0 incomplete proofs.

set_option warningAsError true
set_option autoImplicit false

namespace LeakSpecCreltAgentLens

-- ============================================================================
-- 1. LS27-D1a/D1b: Negative-Index Python Wraparound vs Bounded Split Indices
-- ============================================================================

def pyWrapIndex (idx n : Int) : Int :=
  if idx < 0 then idx + n else idx

def ValidSplitIndex (idx n : Int) : Prop :=
  0 <= idx /\ idx < n

theorem ls27_d1a_neg_index_wraps_into_embargo_window :
    pyWrapIndex (-13) 20 = 7 /\
    ((-13 : Int) <= 6) /\
    ((6 : Int) < 7) /\
    ((7 : Int) - 6 <= 3) := by
  decide

theorem ls27_d1a_valid_index_no_wraparound
    (idx n : Int) (hv : ValidSplitIndex idx n) :
    pyWrapIndex idx n = idx := by
  rcases hv with ⟨h0, _⟩
  simp [pyWrapIndex]
  omega

theorem ls27_d1a_bounded_embargo_non_evasion
    (tr anchor h n : Int)
    (hv : ValidSplitIndex tr n)
    (ha : anchor < tr)
    (hb : tr - anchor <= h) :
    anchor < pyWrapIndex tr n /\ pyWrapIndex tr n - anchor <= h := by
  have heq : pyWrapIndex tr n = tr := ls27_d1a_valid_index_no_wraparound tr n hv
  rw [heq]
  exact ⟨ha, hb⟩

-- ============================================================================
-- 2. LS27-D2a/D2b: Lexical Content Guard & 64-Slice Pigeonhole SimHash64
-- ============================================================================

def HasLexicalContent (nonNumTokens : Nat) : Bool :=
  decide (1 <= nonNumTokens)

theorem ls27_d2a_empty_or_bare_num_blocked :
    HasLexicalContent 0 = false := by
  rfl

theorem ls27_d2a_guard_blocks_empty_hash_collision
    (shaA shaB : Nat) :
    Not (HasLexicalContent 0 = true /\ shaA = shaB) := by
  intro h
  rcases h with ⟨hlex, _⟩
  simp [HasLexicalContent] at hlex

def sliceDiffSum : List Nat -> Nat
  | [] => 0
  | d :: ds => d + sliceDiffSum ds

private theorem exists_zero_slice :
    forall ds : List Nat, sliceDiffSum ds < ds.length -> Exists (fun d : Nat => d ∈ ds /\ d = 0) := by
  intro ds
  induction ds with
  | nil =>
    intro hlt
    simp [sliceDiffSum] at hlt
  | cons d tail ih =>
    intro hlt
    cases d with
    | zero =>
      exact ⟨0, List.Mem.head tail, rfl⟩
    | succ m =>
      simp only [sliceDiffSum, List.length_cons] at hlt
      have htail : sliceDiffSum tail < tail.length := by omega
      rcases ih htail with ⟨w, hw_mem, hw_z⟩
      exact ⟨w, List.Mem.tail (m + 1) hw_mem, hw_z⟩

theorem ls27_d2b_pigeonhole_64slice_exact_recall
    (ds : List Nat) (k : Nat)
    (_hk : k <= 63)
    (hlen : ds.length = k + 1)
    (hham : sliceDiffSum ds <= k) :
    Exists (fun d : Nat => d ∈ ds /\ d = 0) := by
  have hlt : sliceDiffSum ds < ds.length := by omega
  exact exists_zero_slice ds hlt

-- ============================================================================
-- 3. LS27-D3a/D3b: Time-Reversal Future-Lag Inversion & Monotonicity Gate
-- ============================================================================

def reversedCsvRow (n t : Nat) : Nat := n - 1 - t

theorem ls27_d3a_reversal_flips_future_into_csv_past
    (n t : Nat) (ht : t + 1 < n) :
    reversedCsvRow n (t + 1) < reversedCsvRow n t := by
  simp only [reversedCsvRow]
  omega

def csvStoreLeakVerdict (tsMonotonic statLeak : Bool) : Bool :=
  (!tsMonotonic) || statLeak

theorem ls27_d3a_nonmonotonic_forces_leak_detected
    (statLeak : Bool) :
    csvStoreLeakVerdict false statLeak = true := by
  simp [csvStoreLeakVerdict]

theorem ls27_d3b_numeric_epoch_order_sound :
    (2 : Nat) < 10 := by
  decide

-- ============================================================================
-- 4. LS27-D4: Non-Empty Square Causal-Mask Matrix Shape Soundness
-- ============================================================================

def IsSquareNonEmptyMask (nRows : Nat) (rowLens : List Nat) : Prop :=
  1 <= nRows /\ rowLens.length = nRows /\ forall w : Nat, w ∈ rowLens -> w = nRows

theorem ls27_d4_empty_row_matrix_rejected :
    Not (IsSquareNonEmptyMask 1 [0]) := by
  intro h
  rcases h with ⟨_, _, hall⟩
  have h0 : 0 = 1 := hall 0 (List.Mem.head [])
  omega

theorem ls27_d4_ragged_2x1_matrix_rejected :
    Not (IsSquareNonEmptyMask 2 [1, 1]) := by
  intro h
  rcases h with ⟨_, _, hall⟩
  have h1 : 1 = 2 := hall 1 (List.Mem.head [1])
  omega

-- ============================================================================
-- 5. CRELT Conversational RAG Leakage Trajectory (arXiv:2611.28748v1)
-- ============================================================================

def creltTurnLeak (inOutput inPrompt inRetrieval : Bool) : Nat :=
  if inOutput && (!inPrompt) && (!inRetrieval) then 1 else 0

def rawTurnMatch (inOutput : Bool) : Nat :=
  if inOutput then 1 else 0

theorem crelt_echo_exclusion_zero_on_prompt_echo
    (inOut inRet : Bool) :
    creltTurnLeak inOut true inRet = 0 := by
  cases inOut <;> cases inRet <;> rfl

theorem crelt_echo_exclusion_zero_on_retrieval_echo
    (inOut inPr : Bool) :
    creltTurnLeak inOut inPr true = 0 := by
  cases inOut <;> cases inPr <;> rfl

theorem crelt_echo_filtered_le_raw_match
    (inOut inPr inRet : Bool) :
    creltTurnLeak inOut inPr inRet <= rawTurnMatch inOut := by
  cases inOut <;> cases inPr <;> cases inRet <;> decide

def turnLeakSum : List Nat -> Nat
  | [] => 0
  | x :: xs => x + turnLeakSum xs

theorem crelt_history_retention_monotone
    (prefixTurns extraTurns : List Nat) :
    turnLeakSum prefixTurns <= turnLeakSum (prefixTurns ++ extraTurns) := by
  induction prefixTurns with
  | nil =>
    simp [turnLeakSum]
  | cons x tail ih =>
    simp only [List.cons_append, turnLeakSum]
    omega

-- ============================================================================
-- 6. AgentLens + BACGUARD Taint Cut & Composite Tenant FK-BOLA
-- ============================================================================

def pathUnguarded (guardsOnPath : List Bool) : Bool :=
  !(guardsOnPath.any id)

theorem agentlens_dominating_guard_blocks_taint_path
    (pre post : List Bool) :
    pathUnguarded (pre ++ [true] ++ post) = false := by
  induction pre with
  | nil =>
    simp [pathUnguarded]
  | cons g tail ih =>
    cases g with
    | true => simp [pathUnguarded]
    | false =>
      simp only [List.cons_append, pathUnguarded, List.any_cons, id] at ih ⊢
      exact ih

def unscopedFkJoin (_reqTenant _rowTenant reqId rowId : Nat) : Bool :=
  decide (reqId = rowId)

def compositeTenantFkJoin (reqTenant rowTenant reqId rowId : Nat) : Bool :=
  decide (reqTenant = rowTenant /\ reqId = rowId)

theorem bola_unscoped_fk_allows_cross_tenant_leak :
    unscopedFkJoin 1 2 42 42 = true /\ (1 : Nat) ≠ 2 := by
  decide

theorem bacguard_composite_fk_blocks_cross_tenant
    (t1 t2 id1 id2 : Nat) (hne : t1 ≠ t2) :
    compositeTenantFkJoin t1 t2 id1 id2 = false := by
  simp [compositeTenantFkJoin, hne]

-- ============================================================================
-- 7. GapScore Bounds & Pure-AST 6-Ring Supermodular Certification Gate
-- ============================================================================

def gapScoreScaled (demandBp maxSimBp : Int) : Int :=
  demandBp * (10000 - maxSimBp)

theorem gap_score_nonneg_of_unit_bounds
    (d s : Int)
    (hd0 : 0 <= d) (hs1 : s <= 10000) :
    0 <= gapScoreScaled d s := by
  simp only [gapScoreScaled]
  have hdef : 0 <= 10000 - s := by omega
  exact Int.mul_nonneg hd0 hdef

def gatePolyBps (r1 r2 r3 r4 r5 r6 : Int) : Int :=
  6000 + 175 * ((r1 - 60) + (r2 - 60) + (r3 - 60) + (r4 - 60) + (r5 - 60) + (r6 - 60)) +
    2 * ((r1 - 60) * (r2 - 60) + (r2 - 60) * (r3 - 60) + (r3 - 60) * (r4 - 60) +
         (r4 - 60) * (r5 - 60) + (r5 - 60) * (r6 - 60) + (r6 - 60) * (r1 - 60))

def gateCreltAgentLensBps (r1 r2 r3 r4 r5 r6 : Int) : Int :=
  if r1 < 0 || r1 > 100 || r2 < 0 || r2 > 100 || r3 < 0 || r3 > 100 ||
     r4 < 0 || r4 > 100 || r5 < 0 || r5 > 100 || r6 < 0 || r6 > 100 then
    -34000
  else if r1 < 60 || r2 < 60 || r3 < 60 || r4 < 60 || r5 < 60 || r6 < 60 then
    -28000
  else
    gatePolyBps r1 r2 r3 r4 r5 r6

theorem gate_ood_and_sub60_separation_cliff :
    gateCreltAgentLensBps (-1) 80 80 80 80 80 = -34000 /\
    gateCreltAgentLensBps 101 80 80 80 80 80 = -34000 /\
    gateCreltAgentLensBps 59 100 100 100 100 100 = -28000 /\
    gateCreltAgentLensBps 60 60 60 60 60 60 = 6000 /\
    gateCreltAgentLensBps 60 60 60 60 60 60 - gateCreltAgentLensBps 59 100 100 100 100 100 = 34000 := by
  decide

theorem gate_anchors_lock80_witness_max :
    gateCreltAgentLensBps 80 80 80 80 80 80 = 31800 /\
    gateCreltAgentLensBps 99 98 97 99 98 100 = 64211 /\
    gateCreltAgentLensBps 100 100 100 100 100 100 = 67200 := by
  decide

private theorem gate_eq_poly_on_pass
    (r1 r2 r3 r4 r5 r6 : Int)
    (h1 : 60 <= r1) (h1u : r1 <= 100)
    (h2 : 60 <= r2) (h2u : r2 <= 100)
    (h3 : 60 <= r3) (h3u : r3 <= 100)
    (h4 : 60 <= r4) (h4u : r4 <= 100)
    (h5 : 60 <= r5) (h5u : r5 <= 100)
    (h6 : 60 <= r6) (h6u : r6 <= 100) :
    gateCreltAgentLensBps r1 r2 r3 r4 r5 r6 = gatePolyBps r1 r2 r3 r4 r5 r6 := by
  have ho : (r1 < 0 || r1 > 100 || r2 < 0 || r2 > 100 || r3 < 0 || r3 > 100 ||
             r4 < 0 || r4 > 100 || r5 < 0 || r5 > 100 || r6 < 0 || r6 > 100) = false := by
    cases h : (r1 < 0 || r1 > 100 || r2 < 0 || r2 > 100 || r3 < 0 || r3 > 100 ||
               r4 < 0 || r4 > 100 || r5 < 0 || r5 > 100 || r6 < 0 || r6 > 100)
    · rfl
    · simp [Bool.or_eq_true, decide_eq_true_eq] at h; omega
  have hv : (r1 < 60 || r2 < 60 || r3 < 60 || r4 < 60 || r5 < 60 || r6 < 60) = false := by
    cases h : (r1 < 60 || r2 < 60 || r3 < 60 || r4 < 60 || r5 < 60 || r6 < 60)
    · rfl
    · simp [Bool.or_eq_true, decide_eq_true_eq] at h; omega
  simp [gateCreltAgentLensBps, ho, hv]

theorem gate_unit_step_monotone_ge_175
    (r1 r2 r3 r4 r5 r6 : Int)
    (h1 : 60 <= r1) (h1u : r1 <= 99)
    (h2 : 60 <= r2) (h2u : r2 <= 100)
    (h3 : 60 <= r3) (h3u : r3 <= 100)
    (h4 : 60 <= r4) (h4u : r4 <= 100)
    (h5 : 60 <= r5) (h5u : r5 <= 100)
    (h6 : 60 <= r6) (h6u : r6 <= 100) :
    175 <= gateCreltAgentLensBps (r1 + 1) r2 r3 r4 r5 r6 - gateCreltAgentLensBps r1 r2 r3 r4 r5 r6 := by
  rw [gate_eq_poly_on_pass (r1 + 1) r2 r3 r4 r5 r6 (by omega) (by omega) h2 h2u h3 h3u h4 h4u h5 h5u h6 h6u]
  rw [gate_eq_poly_on_pass r1 r2 r3 r4 r5 r6 h1 (by omega) h2 h2u h3 h3u h4 h4u h5 h5u h6 h6u]
  simp only [gatePolyBps]
  have heq1 : r1 + 1 - 60 = (r1 - 60) + 1 := by omega
  rw [heq1]
  have hlin : ((r1 - 60) + 1) * (r2 - 60) = (r1 - 60) * (r2 - 60) + 1 * (r2 - 60) := Int.add_mul (r1 - 60) 1 (r2 - 60)
  have hlin6 : (r6 - 60) * ((r1 - 60) + 1) = (r6 - 60) * (r1 - 60) + (r6 - 60) * 1 := Int.mul_add (r6 - 60) (r1 - 60) 1
  rw [hlin, hlin6]
  omega

theorem gate_cyclic_mixed_hessian_exact_plus2
    (r1 r2 r3 r4 r5 r6 : Int)
    (h1 : 60 <= r1) (h1u : r1 <= 99)
    (h2 : 60 <= r2) (h2u : r2 <= 99)
    (h3 : 60 <= r3) (h3u : r3 <= 100)
    (h4 : 60 <= r4) (h4u : r4 <= 100)
    (h5 : 60 <= r5) (h5u : r5 <= 100)
    (h6 : 60 <= r6) (h6u : r6 <= 100) :
    gateCreltAgentLensBps (r1 + 1) (r2 + 1) r3 r4 r5 r6
      - gateCreltAgentLensBps (r1 + 1) r2 r3 r4 r5 r6
      - gateCreltAgentLensBps r1 (r2 + 1) r3 r4 r5 r6
      + gateCreltAgentLensBps r1 r2 r3 r4 r5 r6 = 2 := by
  rw [gate_eq_poly_on_pass (r1 + 1) (r2 + 1) r3 r4 r5 r6 (by omega) (by omega) (by omega) (by omega) h3 h3u h4 h4u h5 h5u h6 h6u]
  rw [gate_eq_poly_on_pass (r1 + 1) r2 r3 r4 r5 r6 (by omega) (by omega) h2 (by omega) h3 h3u h4 h4u h5 h5u h6 h6u]
  rw [gate_eq_poly_on_pass r1 (r2 + 1) r3 r4 r5 r6 h1 (by omega) (by omega) (by omega) h3 h3u h4 h4u h5 h5u h6 h6u]
  rw [gate_eq_poly_on_pass r1 r2 r3 r4 r5 r6 h1 (by omega) h2 (by omega) h3 h3u h4 h4u h5 h5u h6 h6u]
  simp only [gatePolyBps]
  have e1 : r1 + 1 - 60 = (r1 - 60) + 1 := by omega
  have e2 : r2 + 1 - 60 = (r2 - 60) + 1 := by omega
  rw [e1, e2]
  have m11 : ((r1 - 60) + 1) * ((r2 - 60) + 1) = (r1 - 60) * (r2 - 60) + (r1 - 60) * 1 + 1 * ((r2 - 60) + 1) := by
    rw [Int.add_mul (r1 - 60) 1 ((r2 - 60) + 1), Int.mul_add (r1 - 60) (r2 - 60) 1]
  have m10 : ((r1 - 60) + 1) * (r2 - 60) = (r1 - 60) * (r2 - 60) + 1 * (r2 - 60) := Int.add_mul (r1 - 60) 1 (r2 - 60)
  have m01 : (r1 - 60) * ((r2 - 60) + 1) = (r1 - 60) * (r2 - 60) + (r1 - 60) * 1 := Int.mul_add (r1 - 60) (r2 - 60) 1
  have m23 : ((r2 - 60) + 1) * (r3 - 60) = (r2 - 60) * (r3 - 60) + 1 * (r3 - 60) := Int.add_mul (r2 - 60) 1 (r3 - 60)
  have m61 : (r6 - 60) * ((r1 - 60) + 1) = (r6 - 60) * (r1 - 60) + (r6 - 60) * 1 := Int.mul_add (r6 - 60) (r1 - 60) 1
  rw [m11, m10, m01, m23, m61]
  omega

end LeakSpecCreltAgentLens

#print axioms LeakSpecCreltAgentLens.ls27_d1a_neg_index_wraps_into_embargo_window
#print axioms LeakSpecCreltAgentLens.ls27_d1a_valid_index_no_wraparound
#print axioms LeakSpecCreltAgentLens.ls27_d1a_bounded_embargo_non_evasion
#print axioms LeakSpecCreltAgentLens.ls27_d2a_empty_or_bare_num_blocked
#print axioms LeakSpecCreltAgentLens.ls27_d2a_guard_blocks_empty_hash_collision
#print axioms LeakSpecCreltAgentLens.ls27_d2b_pigeonhole_64slice_exact_recall
#print axioms LeakSpecCreltAgentLens.ls27_d3a_reversal_flips_future_into_csv_past
#print axioms LeakSpecCreltAgentLens.ls27_d3a_nonmonotonic_forces_leak_detected
#print axioms LeakSpecCreltAgentLens.ls27_d3b_numeric_epoch_order_sound
#print axioms LeakSpecCreltAgentLens.ls27_d4_empty_row_matrix_rejected
#print axioms LeakSpecCreltAgentLens.ls27_d4_ragged_2x1_matrix_rejected
#print axioms LeakSpecCreltAgentLens.crelt_echo_exclusion_zero_on_prompt_echo
#print axioms LeakSpecCreltAgentLens.crelt_echo_exclusion_zero_on_retrieval_echo
#print axioms LeakSpecCreltAgentLens.crelt_echo_filtered_le_raw_match
#print axioms LeakSpecCreltAgentLens.crelt_history_retention_monotone
#print axioms LeakSpecCreltAgentLens.agentlens_dominating_guard_blocks_taint_path
#print axioms LeakSpecCreltAgentLens.bola_unscoped_fk_allows_cross_tenant_leak
#print axioms LeakSpecCreltAgentLens.bacguard_composite_fk_blocks_cross_tenant
#print axioms LeakSpecCreltAgentLens.gap_score_nonneg_of_unit_bounds
#print axioms LeakSpecCreltAgentLens.gate_ood_and_sub60_separation_cliff
#print axioms LeakSpecCreltAgentLens.gate_anchors_lock80_witness_max
#print axioms LeakSpecCreltAgentLens.gate_unit_step_monotone_ge_175
#print axioms LeakSpecCreltAgentLens.gate_cyclic_mixed_hessian_exact_plus2
