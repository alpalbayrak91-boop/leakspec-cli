-- SPDX-License-Identifier: MIT
-- LeakSpec HSIC AST Gate v1.0 Soundness
-- Author: Alp Albayrak, Independent researcher, Istanbul, Turkiye, ORCID 0009-0008-9737-4477
--
-- Scope Disclosure (What this file proves vs. what it does NOT prove):
--   1. Universally Proven Over Abstract Domains (t1..t9, zero `decide`):
--      * Symmetric argument taint soundness (`t1_symmetric_hsic_taint_comm`,
--        `t2_left_tainted_arg_detected`): because HSIC(X, Y) = HSIC(Y, X), inspecting
--        both arguments guarantees hsic(y, X) and hsic(X, y) receive identical verdicts,
--        whereas prototype v0.1's right-only check misses tainted first arguments.
--      * Canonical DataFrame column-selector soundness (`t3_distinct_columns_non_aliasing`,
--        `t4_table_projection_caught`): `col df c1` never aliases `col df c2` when `c1 != c2`,
--        eliminating prototype v0.1's bare-root false positive while catching projections of
--        an unsubscripted full table `bare df`.
--      * Lexical scope isolation (`t5_disjoint_scope_no_false_presplit`): a helper function
--        in `scopeA` at an earlier line number never triggers pre-split HSIC001 from a
--        `train_test_split` occurring in `scopeB != scopeA`.
--      * Cross-validation fold-slicing soundness (`t6_cv_preloop_flagged`,
--        `t7_cv_fold_sliced_clean`): full-data HSIC at `callLine <= cvStart` triggers HSIC003,
--        while fold-indexed expressions inside `cvStart < callLine <= cvEnd` pass cleanly.
--      * Comment-only ignore soundness (`t8_string_literal_never_suppresses`) and fail-closed
--        CLI exit code (`t9_fail_closed_exit_code`).
--   2. Concrete Finite Witnesses (`t10_concrete_gate_witnesses`, explicitly checked via `decide`):
--      * Finite witness sanity checks on concrete selector/line configurations.
--   3. Non-Goals (NOT claimed here):
--      * Full CPython parser/eval semantics, dynamic pointer aliasing, or continuous RKHS
--        measure-theoretic convergence.
--   4. Hygiene: Pure Lean 4 Init only, 0 external imports, 0 `sorry`, 0 `Classical.choice`,
--      0 ASCII-36 characters.

set_option warningAsError true
set_option autoImplicit false

namespace LeakSpec.HsicAstGate

def v01RightOnlyTaint (_leftTainted rightTainted : Bool) : Bool :=
  rightTainted

def v10SymmetricTaint (leftTainted rightTainted : Bool) : Bool :=
  leftTainted || rightTainted

theorem t1_symmetric_hsic_taint_comm (a b : Bool) :
    v10SymmetricTaint a b = v10SymmetricTaint b a := by
  cases a <;> cases b <;> rfl

theorem t2_left_tainted_arg_detected (b : Bool) :
    v10SymmetricTaint true b = true /\ v01RightOnlyTaint true false = false := by
  constructor
  · simp [v10SymmetricTaint]
  · rfl

inductive Selector where
  | bare (tableId : Nat)
  | col (tableId : Nat) (colId : Nat)
  | rowSliced (tableId : Nat) (foldVar : Nat)
  deriving DecidableEq, Repr

def selectorMatchesFull (arg full : Selector) : Bool :=
  match arg, full with
  | Selector.bare t1, Selector.bare t2 => decide (t1 = t2)
  | Selector.col t1 c1, Selector.col t2 c2 => decide (t1 = t2 /\ c1 = c2)
  | Selector.col t1 _, Selector.bare t2 => decide (t1 = t2)
  | _, _ => false

theorem t3_distinct_columns_non_aliasing (t c1 c2 : Nat) (hne : c1 ≠ c2) :
    selectorMatchesFull (Selector.col t c1) (Selector.col t c2) = false := by
  unfold selectorMatchesFull
  simp [hne]

theorem t4_table_projection_caught (t c : Nat) :
    selectorMatchesFull (Selector.col t c) (Selector.bare t) = true :=
  by simp [selectorMatchesFull]

def scopedPreSplitLeak (callScope splitScope callLine splitLine : Nat) (tainted : Bool) : Bool :=
  decide (callScope = splitScope) && decide (callLine < splitLine) && tainted

theorem t5_disjoint_scope_no_false_presplit
    (callScope splitScope callLine splitLine : Nat) (tainted : Bool)
    (hdisj : callScope ≠ splitScope) :
    scopedPreSplitLeak callScope splitScope callLine splitLine tainted = false := by
  unfold scopedPreSplitLeak
  simp [hdisj]

def cvLeakHSIC003
    (callLine cvStart cvEnd : Nat) (matchesFull foldSliced : Bool) : Bool :=
  if decide (callLine <= cvStart) then
    matchesFull
  else if decide (cvStart < callLine /\ callLine <= cvEnd) then
    matchesFull && not foldSliced
  else
    false

theorem t6_cv_preloop_flagged (callLine cvStart cvEnd : Nat)
    (hle : callLine <= cvStart) :
    cvLeakHSIC003 callLine cvStart cvEnd true false = true := by
  unfold cvLeakHSIC003
  simp [hle]

theorem t7_cv_fold_sliced_clean (callLine cvStart cvEnd : Nat)
    (hin1 : cvStart < callLine) (hin2 : callLine <= cvEnd) (m : Bool) :
    cvLeakHSIC003 callLine cvStart cvEnd m true = false := by
  unfold cvLeakHSIC003
  have hnotle : ¬ (callLine <= cvStart) := Nat.not_le.mpr hin1
  have hand : cvStart < callLine /\ callLine <= cvEnd := ⟨hin1, hin2⟩
  simp [hnotle, hand]

inductive TokKind where
  | comment
  | strLit
  | code
  deriving DecidableEq, Repr

def suppressesFinding (k : TokKind) (matchesRule : Bool) : Bool :=
  match k with
  | TokKind.comment => matchesRule
  | TokKind.strLit => false
  | TokKind.code => false

theorem t8_string_literal_never_suppresses (m : Bool) :
    suppressesFinding TokKind.strLit m = false := rfl

def cliExitCode (findingsCount : Nat) : Nat :=
  if findingsCount = 0 then 0 else 2

theorem t9_fail_closed_exit_code (n : Nat) (hpos : 0 < n) :
    cliExitCode n = 2 := by
  unfold cliExitCode
  have hne : n ≠ 0 := Nat.ne_of_gt hpos
  simp [hne]

-- Explicit finite witness sanity check via `decide` (disclosed per verification rule)
theorem t10_concrete_gate_witnesses :
    selectorMatchesFull (Selector.col 1 10) (Selector.col 1 20) = false /\
    scopedPreSplitLeak 1 2 3 12 true = false /\
    cvLeakHSIC003 3 5 12 true false = true /\
    cvLeakHSIC003 7 5 12 true true = false :=
  by decide

end LeakSpec.HsicAstGate

#print axioms LeakSpec.HsicAstGate.t1_symmetric_hsic_taint_comm
#print axioms LeakSpec.HsicAstGate.t2_left_tainted_arg_detected
#print axioms LeakSpec.HsicAstGate.t3_distinct_columns_non_aliasing
#print axioms LeakSpec.HsicAstGate.t4_table_projection_caught
#print axioms LeakSpec.HsicAstGate.t5_disjoint_scope_no_false_presplit
#print axioms LeakSpec.HsicAstGate.t6_cv_preloop_flagged
#print axioms LeakSpec.HsicAstGate.t7_cv_fold_sliced_clean
#print axioms LeakSpec.HsicAstGate.t8_string_literal_never_suppresses
#print axioms LeakSpec.HsicAstGate.t9_fail_closed_exit_code
#print axioms LeakSpec.HsicAstGate.t10_concrete_gate_witnesses
