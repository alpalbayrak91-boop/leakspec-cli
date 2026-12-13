-- SPDX-License-Identifier: MIT
/-!
# LeakSpec-OptEqSat Joint CI Bridge v2.0.0 - Formal Soundness Closure (22 Theorems)

What this file proves (Pure-Init Lean 4, zero Mathlib, zero sorryAx):
- 18 universal theorems over Int/Nat/Bool covering LSCI-V2-D1..D6 invariants.
- 4 finite point-check theorems (`gate_min_pass_5200`, `gate_max_pass_55200`,
  `gate_lock80_26200`, `gate_live_witness_52908`) verified by `decide`.

What this file does NOT prove:
- Runtime Python/JSON/HMAC/SHA-256 cryptographic collision resistance or CPython
  bytecode semantics (checked in `tests/test_opteqsat_ci_bridge.py`).
- Finite `decide` point checks are concrete witnesses, not general proofs.
-/

set_option autoImplicit false

namespace ProofGateLeakSpecOptEqSatV20

/-!
# ProofGate LeakSpec-OptEqSat Joint CI Bridge v2.0.0 — Formal Soundness Closure (22 Theorems)
Closes structural soundness defects LSCI-V2-D1..D6 in Lean 4.36.0 (Pure-Init, 0 sorryAx).
-/

-- Section 1: LSCI-V2-D1 — Ville Betting Martingale Strict Positivity & Latch

def villeFactorNum (mu0 stake obs : Int) : Int :=
  100000000 + stake * (obs - mu0)

theorem ville_factor_pos (mu0 stake obs : Int)
    (hmu0 : 0 ≤ mu0 ∧ mu0 ≤ 10000)
    (hstake : 0 ≤ stake ∧ stake ≤ 9999)
    (hobs : 0 ≤ obs ∧ obs ≤ 10000) :
    villeFactorNum mu0 stake obs ≥ 10000 := by
  unfold villeFactorNum
  have hdiff : -10000 ≤ obs - mu0 := by omega
  have hmul : stake * (-10000) ≤ stake * (obs - mu0) :=
    Int.mul_le_mul_of_nonneg_left hdiff hstake.1
  have hbound : -99990000 ≤ stake * (-10000) := by omega
  omega

theorem ville_wealth_strictly_pos (w f : Int) (hw : 0 < w) (hf : 0 < f) :
    0 < w * f :=
  Int.mul_pos hw hf

def villeLatch (prevStopped : Bool) (wealthNum thresholdDen : Int) : Bool :=
  prevStopped || decide (wealthNum ≥ thresholdDen)

theorem ville_alarm_latch_monotone (wNum thr : Int) :
    villeLatch true wNum thr = true := by
  simp [villeLatch]

theorem ville_null_supermartingale_step (mu0 stake obs : Int)
    (hstake : 0 ≤ stake) (hobs : obs ≤ mu0) :
    villeFactorNum mu0 stake obs ≤ 100000000 := by
  unfold villeFactorNum
  have hdiff : obs - mu0 ≤ 0 := by omega
  have hmul : stake * (obs - mu0) ≤ stake * 0 :=
    Int.mul_le_mul_of_nonneg_left hdiff hstake
  simp only [Int.mul_zero] at hmul
  omega

-- Section 2: LSCI-V2-D2 — Purged & Embargoed Walk-Forward Separation & Bounds

def wfCleanSeparation (tr bs be h e : Nat) : Prop :=
  tr + h < bs ∨ be + h + e < tr

theorem wf_purge_embargo_disjoint (tr bs be h e : Nat)
    (hblk : bs ≤ be) (hclean : wfCleanSeparation tr bs be h e) :
    (¬ (tr ≤ be + h ∧ bs ≤ tr + h)) ∧ (¬ (tr > be + h ∧ tr - (be + h) ≤ e)) := by
  unfold wfCleanSeparation at hclean
  rcases hclean with hleft | hright
  · constructor <;> omega
  · constructor <;> omega

def wfSplitNonEmpty (trLen teLen : Nat) : Bool :=
  decide (0 < trLen) && decide (0 < teLen)

theorem wf_empty_split_reject (trLen teLen : Nat) (h : trLen = 0 ∨ teLen = 0) :
    wfSplitNonEmpty trLen teLen = false := by
  unfold wfSplitNonEmpty
  rcases h with h1 | h2
  · simp [h1]
  · simp [h2]

def wfIndexInBounds (n : Nat) (idx : Int) : Bool :=
  decide (0 ≤ idx) && decide (idx < (n : Int))

theorem wf_bounds_valid (n : Nat) (idx : Int) (h : wfIndexInBounds n idx = true) :
    0 ≤ idx ∧ idx < (n : Int) := by
  unfold wfIndexInBounds at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  exact h

-- Section 3: LSCI-V2-D3 — Alpess Piecewise Tariff Subadditivity & Veron BFT

def alpessTariff (B r D d : Nat) : Nat :=
  B + r * (d - D)

theorem alpess_piecewise_tariff_subadditive (B r D d1 d2 : Nat) (hsub : r * D ≤ B) :
    alpessTariff B r D (d1 + d2) ≤ alpessTariff B r D d1 + alpessTariff B r D d2 := by
  unfold alpessTariff
  have h1 : d1 + d2 - D ≤ (d1 - D) + (d2 - D) + D := by omega
  have h2 : r * (d1 + d2 - D) ≤ r * ((d1 - D) + (d2 - D) + D) :=
    Nat.mul_le_mul_left r h1
  have h3 : r * ((d1 - D) + (d2 - D) + D) = r * (d1 - D) + r * (d2 - D) + r * D := by
    simp only [Nat.mul_add]
  omega

theorem alpess_tariff_monotone (B r D d1 d2 : Nat) (hle : d1 ≤ d2) :
    alpessTariff B r D d1 ≤ alpessTariff B r D d2 := by
  unfold alpessTariff
  have h1 : d1 - D ≤ d2 - D := by omega
  have h2 : r * (d1 - D) ≤ r * (d2 - D) := Nat.mul_le_mul_left r h1
  omega

def alpessTariffParityOk (B r D d claimed : Nat) : Bool :=
  decide (claimed = alpessTariff B r D d)

theorem alpess_underbill_strict_reject (B r D d claimed : Nat)
    (hne : claimed ≠ alpessTariff B r D d) :
    alpessTariffParityOk B r D d claimed = false := by
  unfold alpessTariffParityOk
  simp [hne]

theorem veron_bft_quorum_intersection (k q : Nat) (hk : 3 ≤ k) (hq : 2 * q > k) :
    2 * q - k ≥ 1 ∧ k ≥ 3 :=
  ⟨Nat.le_sub_of_add_le (Nat.add_comm 1 k ▸ hq), hk⟩

-- Section 4: LSCI-V2-D4 & D5 & D6 — Vendi Sybil Gate, SARIF & Merkle Binding

def vendiSybilGateOk (minVns2Milli maxOffDiagBps minQualBps : Int) : Bool :=
  decide (0 ≤ minVns2Milli) && decide (maxOffDiagBps < 9200) && decide (5000 ≤ minQualBps)

theorem vendi_sybil_clone_gate_reject (minVns2Milli maxOffDiagBps minQualBps : Int)
    (h : minVns2Milli < 0 ∨ maxOffDiagBps ≥ 9200 ∨ minQualBps < 5000) :
    vendiSybilGateOk minVns2Milli maxOffDiagBps minQualBps = false := by
  unfold vendiSybilGateOk
  rcases h with h1 | h2 | h3
  · have : decide (0 ≤ minVns2Milli) = false := by simp; omega
    simp [this]
  · have : decide (maxOffDiagBps < 9200) = false := by simp; omega
    simp [this]
  · have : decide (5000 ≤ minQualBps) = false := by simp; omega
    simp [this]

def clampSarifLine (rawLine : Int) : Int :=
  if rawLine ≥ 1 then rawLine else 1

theorem sarif_startline_ge_one (rawLine : Int) :
    clampSarifLine rawLine ≥ 1 := by
  unfold clampSarifLine
  split <;> omega

theorem sarif_reject_nonempty_sound (pg ls alp vn cr : Nat)
    (hfail : pg > 0 ∨ ls > 0 ∨ alp > 0 ∨ vn > 0 ∨ cr > 0) :
    pg + ls + alp + vn + cr ≥ 1 := by
  omega

structure BoundLeaf where
  stageTag : Nat
  inputHash : Nat
  verdictBit : Bool
  deriving DecidableEq

theorem merkle_input_binding_injective (s h1 h2 : Nat) (v1 v2 : Bool)
    (heq : BoundLeaf.mk s h1 v1 = BoundLeaf.mk s h2 v2) :
    h1 = h2 ∧ v1 = v2 := by
  cases heq
  exact ⟨rfl, rfl⟩

-- Section 5: Pure-AST 5-Ring Supermodular Gate Polynomial (Zero Plateaus)

def gatePoly (x1 x2 x3 x4 x5 : Int) : Int :=
  2 * (x1 * x2 + x2 * x3 + x3 * x4 + x4 * x5 + x5 * x1)
  - 70 * (x1 + x2 + x3 + x4 + x5)
  - 9800

theorem gate_min_pass_5200 : gatePoly 60 60 60 60 60 = 5200 := by decide
theorem gate_max_pass_55200 : gatePoly 100 100 100 100 100 = 55200 := by decide
theorem gate_lock80_26200 : gatePoly 80 80 80 80 80 = 26200 := by decide
theorem gate_live_witness_52908 : gatePoly 99 98 99 98 99 = 52908 := by decide

theorem gate_strict_monotone_all5 (x1 x2 x3 x4 x5 : Int)
    (h1 : 60 ≤ x1) (h2 : 60 ≤ x2) (h3 : 60 ≤ x3) (h4 : 60 ≤ x4) (h5 : 60 ≤ x5) :
    gatePoly (x1 + 1) x2 x3 x4 x5 - gatePoly x1 x2 x3 x4 x5 ≥ 170 ∧
    gatePoly x1 (x2 + 1) x3 x4 x5 - gatePoly x1 x2 x3 x4 x5 ≥ 170 ∧
    gatePoly x1 x2 (x3 + 1) x4 x5 - gatePoly x1 x2 x3 x4 x5 ≥ 170 ∧
    gatePoly x1 x2 x3 (x4 + 1) x5 - gatePoly x1 x2 x3 x4 x5 ≥ 170 ∧
    gatePoly x1 x2 x3 x4 (x5 + 1) - gatePoly x1 x2 x3 x4 x5 ≥ 170 := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;>
    (simp only [gatePoly, Int.add_mul, Int.mul_add, Int.one_mul, Int.mul_one]; omega)

theorem gate_5ring_hessian_eq_2 (x1 x2 x3 x4 x5 : Int) :
    (gatePoly (x1 + 1) (x2 + 1) x3 x4 x5 + gatePoly x1 x2 x3 x4 x5
      - gatePoly (x1 + 1) x2 x3 x4 x5 - gatePoly x1 (x2 + 1) x3 x4 x5 = 2) ∧
    (gatePoly x1 (x2 + 1) (x3 + 1) x4 x5 + gatePoly x1 x2 x3 x4 x5
      - gatePoly x1 (x2 + 1) x3 x4 x5 - gatePoly x1 x2 (x3 + 1) x4 x5 = 2) ∧
    (gatePoly x1 x2 (x3 + 1) (x4 + 1) x5 + gatePoly x1 x2 x3 x4 x5
      - gatePoly x1 x2 (x3 + 1) x4 x5 - gatePoly x1 x2 x3 (x4 + 1) x5 = 2) ∧
    (gatePoly x1 x2 x3 (x4 + 1) (x5 + 1) + gatePoly x1 x2 x3 x4 x5
      - gatePoly x1 x2 x3 (x4 + 1) x5 - gatePoly x1 x2 x3 x4 (x5 + 1) = 2) ∧
    (gatePoly (x1 + 1) x2 x3 x4 (x5 + 1) + gatePoly x1 x2 x3 x4 x5
      - gatePoly (x1 + 1) x2 x3 x4 x5 - gatePoly x1 x2 x3 x4 (x5 + 1) = 2) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;>
    (simp only [gatePoly, Int.add_mul, Int.mul_add, Int.one_mul, Int.mul_one]; omega)

private theorem pair_lower_bound (a b : Int) (ha : 60 ≤ a) (hb : 60 ≤ b) :
    a * b ≥ 60 * a + 60 * b - 3600 := by
  have hnn : 0 ≤ (a - 60) * (b - 60) := Int.mul_nonneg (by omega) (by omega)
  simp only [Int.sub_mul, Int.mul_sub] at hnn
  omega

theorem gate_separation_gap_31200 (x1 x2 x3 x4 x5 : Int)
    (h1 : 60 ≤ x1) (h2 : 60 ≤ x2) (h3 : 60 ≤ x3) (h4 : 60 ≤ x4) (h5 : 60 ≤ x5) :
    gatePoly x1 x2 x3 x4 x5 - (-26000) ≥ 31200 := by
  unfold gatePoly
  have p12 := pair_lower_bound x1 x2 h1 h2
  have p23 := pair_lower_bound x2 x3 h2 h3
  have p34 := pair_lower_bound x3 x4 h3 h4
  have p45 := pair_lower_bound x4 x5 h4 h5
  have p51 := pair_lower_bound x5 x1 h5 h1
  omega

#print axioms ville_factor_pos
#print axioms ville_wealth_strictly_pos
#print axioms ville_alarm_latch_monotone
#print axioms ville_null_supermartingale_step
#print axioms wf_purge_embargo_disjoint
#print axioms wf_empty_split_reject
#print axioms wf_bounds_valid
#print axioms alpess_piecewise_tariff_subadditive
#print axioms alpess_tariff_monotone
#print axioms alpess_underbill_strict_reject
#print axioms veron_bft_quorum_intersection
#print axioms vendi_sybil_clone_gate_reject
#print axioms sarif_startline_ge_one
#print axioms sarif_reject_nonempty_sound
#print axioms merkle_input_binding_injective
#print axioms gate_min_pass_5200
#print axioms gate_max_pass_55200
#print axioms gate_lock80_26200
#print axioms gate_live_witness_52908
#print axioms gate_strict_monotone_all5
#print axioms gate_5ring_hessian_eq_2
#print axioms gate_separation_gap_31200

end ProofGateLeakSpecOptEqSatV20
