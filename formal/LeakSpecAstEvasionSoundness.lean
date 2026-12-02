-- SPDX-License-Identifier: MIT
-- LeakSpec AST Evasion Soundness: Constructive Pure-Init Lean 4.36.0 Proofs
--
-- Scope (What this module proves):
--   1. Core integer constant-folding evaluator (IntExpr: const, neg, add, sub, mul)
--      soundness: negative folded values always trigger isLookaheadLag, and sign/sum
--      preservation holds for negated positive constants, sums of negatives, and
--      positive-by-negative products.
--   2. Token-kind inline-ignore soundness (TokenKind: comment | strLit | code):
--      string literals and code tokens can never trigger commentIgnoreLine, and any
--      suppressed line is witnessed by an explicit comment token on that line.
--   3. merge_asof direction soundness (AsOfDir: backward | forward | nearest):
--      dir != backward iff allowsFutureMatch dir = true, and backward direction
--      (rightTs <= leftTs) never permits strict future timestamps (leftTs < rightTs).
--   4. Deterministic LS-AST-001..006 rule mapping (completeness, surjectivity, and
--      pairwise-distinct rule numbers) and fail-closed CLI exit code
--      (findings != [] -> exitCode = 2).
--
-- Non-Goals (What this module does NOT prove):
--   * Full Python 3 syntax, AST parser, or runtime evaluation semantics.
--   * Dynamic aliasing, inter-procedural dataflow, monkey-patching, exec/eval, or
--     arbitrary runtime expressions beyond the modeled IntExpr fragment.
--   * Byte-level equivalence with CPython's tokenize module or regex engines.
--   * Absence of false negatives outside the modeled six rules (LS-AST-001..006).
--
-- Pure Lean 4 Init only: 0 external imports, 0 sorry, 0 Classical.choice.

set_option warningAsError true
set_option autoImplicit false

namespace LeakSpec.AstEvasion

inductive IntExpr where
  | const (n : Int)
  | neg (e : IntExpr)
  | add (lhs rhs : IntExpr)
  | sub (lhs rhs : IntExpr)
  | mul (lhs rhs : IntExpr)
  deriving DecidableEq, Repr

def evalIntExpr : IntExpr -> Int
  | IntExpr.const n => n
  | IntExpr.neg e => -evalIntExpr e
  | IntExpr.add lhs rhs => evalIntExpr lhs + evalIntExpr rhs
  | IntExpr.sub lhs rhs => evalIntExpr lhs - evalIntExpr rhs
  | IntExpr.mul lhs rhs => evalIntExpr lhs * evalIntExpr rhs

def isLookaheadLag (k : Int) : Bool :=
  decide (k < 0)

theorem evalIntExpr_neg_implies_lookahead (e : IntExpr) (hneg : evalIntExpr e < 0) :
    isLookaheadLag (evalIntExpr e) = true := by
  simp [isLookaheadLag, hneg]

theorem evalIntExpr_lt_zero_iff_lookahead (e : IntExpr) :
    evalIntExpr e < 0 <-> isLookaheadLag (evalIntExpr e) = true := by
  simp [isLookaheadLag]

theorem neg_pos_const_sign_preserved (n : Int) (hpos : 0 < n) :
    evalIntExpr (IntExpr.neg (IntExpr.const n)) < 0 /\
    isLookaheadLag (evalIntExpr (IntExpr.neg (IntExpr.const n))) = true := by
  have hlt : evalIntExpr (IntExpr.neg (IntExpr.const n)) < 0 := by
    simp only [evalIntExpr]
    have hneg : -n < -(0 : Int) := Int.neg_lt_neg hpos
    rw [Int.neg_zero] at hneg
    exact hneg
  exact ⟨hlt, evalIntExpr_neg_implies_lookahead (IntExpr.neg (IntExpr.const n)) hlt⟩

theorem add_neg_expr_preserved (e1 e2 : IntExpr)
    (h1 : evalIntExpr e1 < 0) (h2 : evalIntExpr e2 < 0) :
    evalIntExpr (IntExpr.add e1 e2) < 0 /\
    isLookaheadLag (evalIntExpr (IntExpr.add e1 e2)) = true := by
  have hlt : evalIntExpr (IntExpr.add e1 e2) < 0 := by
    simp only [evalIntExpr]
    exact Int.add_neg h1 h2
  exact ⟨hlt, evalIntExpr_neg_implies_lookahead (IntExpr.add e1 e2) hlt⟩

theorem add_neg_const_sum_preserved (a b : Int) (ha : a < 0) (hb : b < 0) :
    evalIntExpr (IntExpr.add (IntExpr.const a) (IntExpr.const b)) = a + b /\
    evalIntExpr (IntExpr.add (IntExpr.const a) (IntExpr.const b)) < 0 /\
    isLookaheadLag (evalIntExpr (IntExpr.add (IntExpr.const a) (IntExpr.const b))) = true := by
  have hval : evalIntExpr (IntExpr.add (IntExpr.const a) (IntExpr.const b)) = a + b := rfl
  have hlt : evalIntExpr (IntExpr.add (IntExpr.const a) (IntExpr.const b)) < 0 := by
    simp only [evalIntExpr]
    exact Int.add_neg ha hb
  exact ⟨hval, hlt, evalIntExpr_neg_implies_lookahead (IntExpr.add (IntExpr.const a) (IntExpr.const b)) hlt⟩

theorem sub_lt_implies_lookahead (e1 e2 : IntExpr)
    (hlt : evalIntExpr e1 < evalIntExpr e2) :
    evalIntExpr (IntExpr.sub e1 e2) < 0 /\
    isLookaheadLag (evalIntExpr (IntExpr.sub e1 e2)) = true := by
  have hsub : evalIntExpr (IntExpr.sub e1 e2) < 0 := by
    simp only [evalIntExpr]
    have hadd : evalIntExpr e1 + (-evalIntExpr e2) < evalIntExpr e2 + (-evalIntExpr e2) :=
      Int.add_lt_add_right hlt (-evalIntExpr e2)
    rw [Int.add_right_neg, ← Int.sub_eq_add_neg] at hadd
    exact hadd
  exact ⟨hsub, evalIntExpr_neg_implies_lookahead (IntExpr.sub e1 e2) hsub⟩

theorem mul_pos_neg_preserved (e1 e2 : IntExpr)
    (hpos : 0 < evalIntExpr e1) (hneg : evalIntExpr e2 < 0) :
    evalIntExpr (IntExpr.mul e1 e2) < 0 /\
    isLookaheadLag (evalIntExpr (IntExpr.mul e1 e2)) = true := by
  have hmul : evalIntExpr (IntExpr.mul e1 e2) < 0 := by
    simp only [evalIntExpr]
    exact Int.mul_neg_of_pos_of_neg hpos hneg
  exact ⟨hmul, evalIntExpr_neg_implies_lookahead (IntExpr.mul e1 e2) hmul⟩

inductive TokenKind where
  | comment
  | strLit
  | code
  deriving DecidableEq, Repr

structure SourceToken where
  kind : TokenKind
  line : Nat
  hasIgnoreDirective : Bool
  deriving DecidableEq, Repr

def tokenTriggersIgnore (tok : SourceToken) : Bool :=
  match tok.kind with
  | TokenKind.comment => tok.hasIgnoreDirective
  | TokenKind.strLit => false
  | TokenKind.code => false

def commentIgnoreLine : List SourceToken -> Nat -> Bool
  | [], _ => false
  | tok :: rest, lineNo =>
      if tok.line = lineNo then
        tokenTriggersIgnore tok || commentIgnoreLine rest lineNo
      else
        commentIgnoreLine rest lineNo

theorem strLit_never_triggers_ignore (tok : SourceToken)
    (hkind : tok.kind = TokenKind.strLit) :
    tokenTriggersIgnore tok = false := by
  simp [tokenTriggersIgnore, hkind]

theorem code_never_triggers_ignore (tok : SourceToken)
    (hkind : tok.kind = TokenKind.code) :
    tokenTriggersIgnore tok = false := by
  simp [tokenTriggersIgnore, hkind]

theorem non_comment_stream_never_ignores
    (tokens : List SourceToken) (lineNo : Nat)
    (hno_comment : forall tok : SourceToken, tok ∈ tokens ->
      tok.kind = TokenKind.strLit \/ tok.kind = TokenKind.code) :
    commentIgnoreLine tokens lineNo = false := by
  induction tokens with
  | nil =>
    rfl
  | cons tok rest ih =>
    have htok : tok.kind = TokenKind.strLit \/ tok.kind = TokenKind.code :=
      hno_comment tok (List.Mem.head rest)
    have htrig : tokenTriggersIgnore tok = false := by
      rcases htok with hs | hc
      · exact strLit_never_triggers_ignore tok hs
      · exact code_never_triggers_ignore tok hc
    have hrest : commentIgnoreLine rest lineNo = false :=
      ih (fun t ht => hno_comment t (List.Mem.tail tok ht))
    simp only [commentIgnoreLine]
    split
    · simp [htrig, hrest]
    · exact hrest

theorem commentIgnoreLine_implies_comment_witness
    (tokens : List SourceToken) (lineNo : Nat)
    (hign : commentIgnoreLine tokens lineNo = true) :
    Exists (fun tok : SourceToken =>
      tok ∈ tokens /\ tok.kind = TokenKind.comment /\
      tok.line = lineNo /\ tok.hasIgnoreDirective = true) := by
  induction tokens with
  | nil =>
    simp [commentIgnoreLine] at hign
  | cons tok rest ih =>
    simp only [commentIgnoreLine] at hign
    split at hign
    · rename_i hline
      cases htok_trig : tokenTriggersIgnore tok with
      | true =>
        cases hkind : tok.kind with
        | comment =>
          have hdir : tok.hasIgnoreDirective = true := by
            simpa [tokenTriggersIgnore, hkind] using htok_trig
          exact ⟨tok, List.Mem.head rest, hkind, hline, hdir⟩
        | strLit =>
          simp [tokenTriggersIgnore, hkind] at htok_trig
        | code =>
          simp [tokenTriggersIgnore, hkind] at htok_trig
      | false =>
        simp [htok_trig] at hign
        rcases ih hign with ⟨w, hw_mem, hw_kind, hw_line, hw_dir⟩
        exact ⟨w, List.Mem.tail tok hw_mem, hw_kind, hw_line, hw_dir⟩
    · rcases ih hign with ⟨w, hw_mem, hw_kind, hw_line, hw_dir⟩
      exact ⟨w, List.Mem.tail tok hw_mem, hw_kind, hw_line, hw_dir⟩

inductive AsOfDir where
  | backward
  | forward
  | nearest
  deriving DecidableEq, Repr

def allowsFutureMatch : AsOfDir -> Bool
  | AsOfDir.backward => false
  | AsOfDir.forward => true
  | AsOfDir.nearest => true

def asofMatchAllowed (dir : AsOfDir) (leftTs rightTs : Int) : Prop :=
  match dir with
  | AsOfDir.backward => rightTs <= leftTs
  | AsOfDir.forward => leftTs <= rightTs
  | AsOfDir.nearest => True

theorem asof_dir_ne_backward_iff_allows_future (dir : AsOfDir) :
    dir ≠ AsOfDir.backward <-> allowsFutureMatch dir = true := by
  cases dir with
  | backward =>
    constructor
    · intro hne
      exact False.elim (hne rfl)
    · intro htrue
      simp [allowsFutureMatch] at htrue
  | forward =>
    constructor
    · intro _
      rfl
    · intro _ heq
      cases heq
  | nearest =>
    constructor
    · intro _
      rfl
    · intro _ heq
      cases heq

theorem asof_backward_no_future_lookahead (leftTs rightTs : Int)
    (hmatch : asofMatchAllowed AsOfDir.backward leftTs rightTs) :
    Not (leftTs < rightTs) := by
  simp only [asofMatchAllowed] at hmatch
  exact Int.not_lt.mpr hmatch

theorem asof_non_backward_permits_future (dir : AsOfDir) (leftTs : Int)
    (hne : dir ≠ AsOfDir.backward) :
    asofMatchAllowed dir leftTs (leftTs + 1) /\ leftTs < leftTs + 1 := by
  have hlt : leftTs < leftTs + 1 := by
    have h01 : (0 : Int) < 1 := Int.zero_lt_one
    have hadd : leftTs + 0 < leftTs + 1 := Int.add_lt_add_left h01 leftTs
    rw [Int.add_zero] at hadd
    exact hadd
  cases dir with
  | backward =>
    exact False.elim (hne rfl)
  | forward =>
    exact ⟨Int.le_of_lt hlt, hlt⟩
  | nearest =>
    exact ⟨trivial, hlt⟩

inductive AstRuleId where
  | lsAst001
  | lsAst002
  | lsAst003
  | lsAst004
  | lsAst005
  | lsAst006
  deriving DecidableEq, Repr

def ruleNumber : AstRuleId -> Nat
  | AstRuleId.lsAst001 => 1
  | AstRuleId.lsAst002 => 2
  | AstRuleId.lsAst003 => 3
  | AstRuleId.lsAst004 => 4
  | AstRuleId.lsAst005 => 5
  | AstRuleId.lsAst006 => 6

def ruleCode : AstRuleId -> String
  | AstRuleId.lsAst001 => "LS-AST-001"
  | AstRuleId.lsAst002 => "LS-AST-002"
  | AstRuleId.lsAst003 => "LS-AST-003"
  | AstRuleId.lsAst004 => "LS-AST-004"
  | AstRuleId.lsAst005 => "LS-AST-005"
  | AstRuleId.lsAst006 => "LS-AST-006"

inductive EvasionPattern where
  | negShift (e : IntExpr)
  | centeredRolling
  | backwardFill
  | preSplitFit
  | negDiffOrPctChange (e : IntExpr)
  | nonBackwardMergeAsof (dir : AsOfDir)
  deriving DecidableEq, Repr

def mapPatternToRule : EvasionPattern -> AstRuleId
  | EvasionPattern.negShift _ => AstRuleId.lsAst001
  | EvasionPattern.centeredRolling => AstRuleId.lsAst002
  | EvasionPattern.backwardFill => AstRuleId.lsAst003
  | EvasionPattern.preSplitFit => AstRuleId.lsAst004
  | EvasionPattern.negDiffOrPctChange _ => AstRuleId.lsAst005
  | EvasionPattern.nonBackwardMergeAsof _ => AstRuleId.lsAst006

structure AstFinding where
  rule : AstRuleId
  line : Nat
  col : Nat
  deriving DecidableEq, Repr

def exitCode : List AstFinding -> Nat
  | [] => 0
  | _ :: _ => 2

theorem ruleNumber_injective (r1 r2 : AstRuleId) (heq : ruleNumber r1 = ruleNumber r2) :
    r1 = r2 := by
  cases r1 <;> cases r2 <;> first | rfl | cases heq

theorem mapPatternToRule_surjective (r : AstRuleId) :
    Exists (fun p : EvasionPattern => mapPatternToRule p = r) := by
  cases r with
  | lsAst001 => exact ⟨EvasionPattern.negShift (IntExpr.const (-1)), rfl⟩
  | lsAst002 => exact ⟨EvasionPattern.centeredRolling, rfl⟩
  | lsAst003 => exact ⟨EvasionPattern.backwardFill, rfl⟩
  | lsAst004 => exact ⟨EvasionPattern.preSplitFit, rfl⟩
  | lsAst005 => exact ⟨EvasionPattern.negDiffOrPctChange (IntExpr.const (-1)), rfl⟩
  | lsAst006 => exact ⟨EvasionPattern.nonBackwardMergeAsof AsOfDir.forward, rfl⟩

theorem rule_mapping_sound (e : IntExpr) (dir : AsOfDir) :
    ruleCode (mapPatternToRule (EvasionPattern.negShift e)) = "LS-AST-001" /\
    ruleCode (mapPatternToRule EvasionPattern.centeredRolling) = "LS-AST-002" /\
    ruleCode (mapPatternToRule EvasionPattern.backwardFill) = "LS-AST-003" /\
    ruleCode (mapPatternToRule EvasionPattern.preSplitFit) = "LS-AST-004" /\
    ruleCode (mapPatternToRule (EvasionPattern.negDiffOrPctChange e)) = "LS-AST-005" /\
    ruleCode (mapPatternToRule (EvasionPattern.nonBackwardMergeAsof dir)) = "LS-AST-006" := by
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem exitCode_fail_closed (findings : List AstFinding) (hne : findings ≠ []) :
    exitCode findings = 2 := by
  cases findings with
  | nil =>
    exact False.elim (hne rfl)
  | cons _ _ =>
    rfl

theorem exitCode_zero_iff_empty (findings : List AstFinding) :
    exitCode findings = 0 <-> findings = [] := by
  cases findings with
  | nil =>
    constructor
    · intro _; rfl
    · intro _; rfl
  | cons _ _ =>
    constructor
    · intro h; cases h
    · intro h; cases h

end LeakSpec.AstEvasion

#print axioms LeakSpec.AstEvasion.evalIntExpr_neg_implies_lookahead
#print axioms LeakSpec.AstEvasion.evalIntExpr_lt_zero_iff_lookahead
#print axioms LeakSpec.AstEvasion.neg_pos_const_sign_preserved
#print axioms LeakSpec.AstEvasion.add_neg_expr_preserved
#print axioms LeakSpec.AstEvasion.add_neg_const_sum_preserved
#print axioms LeakSpec.AstEvasion.sub_lt_implies_lookahead
#print axioms LeakSpec.AstEvasion.mul_pos_neg_preserved
#print axioms LeakSpec.AstEvasion.strLit_never_triggers_ignore
#print axioms LeakSpec.AstEvasion.code_never_triggers_ignore
#print axioms LeakSpec.AstEvasion.non_comment_stream_never_ignores
#print axioms LeakSpec.AstEvasion.commentIgnoreLine_implies_comment_witness
#print axioms LeakSpec.AstEvasion.asof_dir_ne_backward_iff_allows_future
#print axioms LeakSpec.AstEvasion.asof_backward_no_future_lookahead
#print axioms LeakSpec.AstEvasion.asof_non_backward_permits_future
#print axioms LeakSpec.AstEvasion.ruleNumber_injective
#print axioms LeakSpec.AstEvasion.mapPatternToRule_surjective
#print axioms LeakSpec.AstEvasion.rule_mapping_sound
#print axioms LeakSpec.AstEvasion.exitCode_fail_closed
#print axioms LeakSpec.AstEvasion.exitCode_zero_iff_empty
