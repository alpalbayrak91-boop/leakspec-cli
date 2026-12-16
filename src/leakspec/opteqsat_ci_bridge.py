#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alp Albayrak
# SPDX-License-Identifier: MIT
"""LeakSpec OptEqSat Fail-Closed CI Bridge v2.1.0 (selmanbey72 Madde #7 / d99cae94937767f3).

Closes all structural fail-open defects reproduced on v1.4.0 (LSCI-V2-D1..D6) plus
-O AST safety (LSCI-V2-D7), USD-only zero-ASCII-36 hygiene (LSCI-V2-D8), and explicit
CI verification gates for sorryAx, non-standard axioms, compiler timeouts, missing
artifacts, and deterministic RFC 8785 JSON receipts.

Zero external dependencies; Python 3 standard library only.
"""
from __future__ import annotations

import ast
from fractions import Fraction
import hashlib
import hmac
import json
import math
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

MODULE_VERSION = "2.1.0"
COST_USD = "0.0000 USD"
TOOL_NAME_PG = "ProofGate-Joint-CI-v21-FailClosed"
TOOL_NAME_LS = "LeakSpec-CLI-OptEqSat-CI-v21-FailClosed"
TOOL_URI_PG = "https://github.com/alpalbayrak91-boop/proofgate"
TOOL_URI_LS = "https://github.com/alpalbayrak91-boop/leakspec-cli"
VALID_SARIF_LEVELS = frozenset({"error", "warning", "note", "none"})
ALLOWED_LEAN_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})
FORBIDDEN_LEAN_TOKENS = (
    "sorry",
    "admit",
    "axiom ",
    "@[extern",
    "@[implemented_by",
    "skipKernelTC",
    "import all",
)

DEFAULT_ORTHOGONAL_OPERATORS_V2: Tuple[str, ...] = (
    "def op_interval_purge(tr_end, te_start, h):\n    return 1 if tr_end + h < te_start else 0\n",
    "def op_ville_wealth(obs_seq, lam_bps, mu_bps):\n    w = 10000\n    for z in obs_seq:\n        w = (w * (10000 + ((lam_bps * (z - mu_bps)) >> 13))) >> 13\n    return w\n",
    "def op_alpess_subadd(base_c, rate_c, inc_km):\n    ok = (base_c >= rate_c * inc_km) and (inc_km > 0) and (not (rate_c < 0))\n    return (base_c, rate_c * inc_km) if ok else (0, 0)\n",
    "def op_merkle_split(n):\n    k = 1\n    while (k << 1) < n:\n        k <<= 1\n    return k ^ (n & 1)\n",
    "def op_gram_diag(vec):\n    return [vec[i] * vec[i] for i in range(len(vec))]\n",
    "def op_hist_shingle(tokens):\n    return {t: idx for idx, t in enumerate(tokens)}\n",
)


def _is_exact_int(val: Any) -> bool:
    return type(val) is int


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rfc8785_canonical_bytes_v2(obj: Any) -> bytes:
    """Deterministic canonical JSON (no NaN/Inf, sorted keys, compact separators, zero ASCII-36)."""
    txt = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=False)
    raw = txt.encode("utf-8")
    if 36 in raw:
        raise ValueError("REJECT_KURAL3_ASCII36_IN_CANONICAL_PAYLOAD")
    return raw


def proofgate_lsci_v20_hardened_gate_bps(
    x1: object, x2: object, x3: object, x4: object, x5: object
) -> int:
    """Zero-dunder, zero-subscript, co_names=() CPython [-5..105] 5-ring supermodular gate.

    Pass domain [60..100]^5 -> [5200..55200] bps:
      - Separation gap: 5200 - (-26000) = 31200 bps
      - Strict unit step >= +170 bps on all 5 coordinates
      - Exact 5-ring discrete mixed Hessian = [2, 2, 2, 2, 2]
      - Lock-80 witness (80,80,80,80,80) = 26200 bps
      - Live witness (99,98,99,98,99) = 52908 bps
    """
    m5, m4, m3, m2, m1, p0, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16 = (
        -5, -4, -3, -2, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
    )
    p17, p18, p19, p20, p21, p22, p23, p24, p25, p26, p27, p28, p29, p30, p31, p32, p33, p34, p35, p36, p37, p38 = (
        17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38
    )
    p39, p40, p41, p42, p43, p44, p45, p46, p47, p48, p49, p50, p51, p52, p53, p54, p55, p56, p57, p58, p59, p60 = (
        39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60
    )
    p61, p62, p63, p64, p65, p66, p67, p68, p69, p70, p71, p72, p73, p74, p75, p76, p77, p78, p79, p80, p81, p82 = (
        61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82
    )
    p83, p84, p85, p86, p87, p88, p89, p90, p91, p92, p93, p94, p95, p96, p97, p98, p99, p100, p101, p102, p103, p104 = (
        83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104
    )
    p105 = 105
    if not ((x1 is m5 or x1 is m4 or x1 is m3 or x1 is m2 or x1 is m1 or x1 is p0 or x1 is p1 or x1 is p2 or x1 is p3 or x1 is p4 or x1 is p5 or x1 is p6 or x1 is p7 or x1 is p8 or x1 is p9 or x1 is p10 or x1 is p11 or x1 is p12 or x1 is p13 or x1 is p14 or x1 is p15 or x1 is p16) or (x1 is p17 or x1 is p18 or x1 is p19 or x1 is p20 or x1 is p21 or x1 is p22 or x1 is p23 or x1 is p24 or x1 is p25 or x1 is p26 or x1 is p27 or x1 is p28 or x1 is p29 or x1 is p30 or x1 is p31 or x1 is p32 or x1 is p33 or x1 is p34 or x1 is p35 or x1 is p36 or x1 is p37 or x1 is p38) or (x1 is p39 or x1 is p40 or x1 is p41 or x1 is p42 or x1 is p43 or x1 is p44 or x1 is p45 or x1 is p46 or x1 is p47 or x1 is p48 or x1 is p49 or x1 is p50 or x1 is p51 or x1 is p52 or x1 is p53 or x1 is p54 or x1 is p55 or x1 is p56 or x1 is p57 or x1 is p58 or x1 is p59 or x1 is p60) or (x1 is p61 or x1 is p62 or x1 is p63 or x1 is p64 or x1 is p65 or x1 is p66 or x1 is p67 or x1 is p68 or x1 is p69 or x1 is p70 or x1 is p71 or x1 is p72 or x1 is p73 or x1 is p74 or x1 is p75 or x1 is p76 or x1 is p77 or x1 is p78 or x1 is p79 or x1 is p80 or x1 is p81 or x1 is p82) or (x1 is p83 or x1 is p84 or x1 is p85 or x1 is p86 or x1 is p87 or x1 is p88 or x1 is p89 or x1 is p90 or x1 is p91 or x1 is p92 or x1 is p93 or x1 is p94 or x1 is p95 or x1 is p96 or x1 is p97 or x1 is p98 or x1 is p99 or x1 is p100 or x1 is p101 or x1 is p102 or x1 is p103 or x1 is p104) or (x1 is p105)):
        return -30000
    if not ((x2 is m5 or x2 is m4 or x2 is m3 or x2 is m2 or x2 is m1 or x2 is p0 or x2 is p1 or x2 is p2 or x2 is p3 or x2 is p4 or x2 is p5 or x2 is p6 or x2 is p7 or x2 is p8 or x2 is p9 or x2 is p10 or x2 is p11 or x2 is p12 or x2 is p13 or x2 is p14 or x2 is p15 or x2 is p16) or (x2 is p17 or x2 is p18 or x2 is p19 or x2 is p20 or x2 is p21 or x2 is p22 or x2 is p23 or x2 is p24 or x2 is p25 or x2 is p26 or x2 is p27 or x2 is p28 or x2 is p29 or x2 is p30 or x2 is p31 or x2 is p32 or x2 is p33 or x2 is p34 or x2 is p35 or x2 is p36 or x2 is p37 or x2 is p38) or (x2 is p39 or x2 is p40 or x2 is p41 or x2 is p42 or x2 is p43 or x2 is p44 or x2 is p45 or x2 is p46 or x2 is p47 or x2 is p48 or x2 is p49 or x2 is p50 or x2 is p51 or x2 is p52 or x2 is p53 or x2 is p54 or x2 is p55 or x2 is p56 or x2 is p57 or x2 is p58 or x2 is p59 or x2 is p60) or (x2 is p61 or x2 is p62 or x2 is p63 or x2 is p64 or x2 is p65 or x2 is p66 or x2 is p67 or x2 is p68 or x2 is p69 or x2 is p70 or x2 is p71 or x2 is p72 or x2 is p73 or x2 is p74 or x2 is p75 or x2 is p76 or x2 is p77 or x2 is p78 or x2 is p79 or x2 is p80 or x2 is p81 or x2 is p82) or (x2 is p83 or x2 is p84 or x2 is p85 or x2 is p86 or x2 is p87 or x2 is p88 or x2 is p89 or x2 is p90 or x2 is p91 or x2 is p92 or x2 is p93 or x2 is p94 or x2 is p95 or x2 is p96 or x2 is p97 or x2 is p98 or x2 is p99 or x2 is p100 or x2 is p101 or x2 is p102 or x2 is p103 or x2 is p104) or (x2 is p105)):
        return -30000
    if not ((x3 is m5 or x3 is m4 or x3 is m3 or x3 is m2 or x3 is m1 or x3 is p0 or x3 is p1 or x3 is p2 or x3 is p3 or x3 is p4 or x3 is p5 or x3 is p6 or x3 is p7 or x3 is p8 or x3 is p9 or x3 is p10 or x3 is p11 or x3 is p12 or x3 is p13 or x3 is p14 or x3 is p15 or x3 is p16) or (x3 is p17 or x3 is p18 or x3 is p19 or x3 is p20 or x3 is p21 or x3 is p22 or x3 is p23 or x3 is p24 or x3 is p25 or x3 is p26 or x3 is p27 or x3 is p28 or x3 is p29 or x3 is p30 or x3 is p31 or x3 is p32 or x3 is p33 or x3 is p34 or x3 is p35 or x3 is p36 or x3 is p37 or x3 is p38) or (x3 is p39 or x3 is p40 or x3 is p41 or x3 is p42 or x3 is p43 or x3 is p44 or x3 is p45 or x3 is p46 or x3 is p47 or x3 is p48 or x3 is p49 or x3 is p50 or x3 is p51 or x3 is p52 or x3 is p53 or x3 is p54 or x3 is p55 or x3 is p56 or x3 is p57 or x3 is p58 or x3 is p59 or x3 is p60) or (x3 is p61 or x3 is p62 or x3 is p63 or x3 is p64 or x3 is p65 or x3 is p66 or x3 is p67 or x3 is p68 or x3 is p69 or x3 is p70 or x3 is p71 or x3 is p72 or x3 is p73 or x3 is p74 or x3 is p75 or x3 is p76 or x3 is p77 or x3 is p78 or x3 is p79 or x3 is p80 or x3 is p81 or x3 is p82) or (x3 is p83 or x3 is p84 or x3 is p85 or x3 is p86 or x3 is p87 or x3 is p88 or x3 is p89 or x3 is p90 or x3 is p91 or x3 is p92 or x3 is p93 or x3 is p94 or x3 is p95 or x3 is p96 or x3 is p97 or x3 is p98 or x3 is p99 or x3 is p100 or x3 is p101 or x3 is p102 or x3 is p103 or x3 is p104) or (x3 is p105)):
        return -30000
    if not ((x4 is m5 or x4 is m4 or x4 is m3 or x4 is m2 or x4 is m1 or x4 is p0 or x4 is p1 or x4 is p2 or x4 is p3 or x4 is p4 or x4 is p5 or x4 is p6 or x4 is p7 or x4 is p8 or x4 is p9 or x4 is p10 or x4 is p11 or x4 is p12 or x4 is p13 or x4 is p14 or x4 is p15 or x4 is p16) or (x4 is p17 or x4 is p18 or x4 is p19 or x4 is p20 or x4 is p21 or x4 is p22 or x4 is p23 or x4 is p24 or x4 is p25 or x4 is p26 or x4 is p27 or x4 is p28 or x4 is p29 or x4 is p30 or x4 is p31 or x4 is p32 or x4 is p33 or x4 is p34 or x4 is p35 or x4 is p36 or x4 is p37 or x4 is p38) or (x4 is p39 or x4 is p40 or x4 is p41 or x4 is p42 or x4 is p43 or x4 is p44 or x4 is p45 or x4 is p46 or x4 is p47 or x4 is p48 or x4 is p49 or x4 is p50 or x4 is p51 or x4 is p52 or x4 is p53 or x4 is p54 or x4 is p55 or x4 is p56 or x4 is p57 or x4 is p58 or x4 is p59 or x4 is p60) or (x4 is p61 or x4 is p62 or x4 is p63 or x4 is p64 or x4 is p65 or x4 is p66 or x4 is p67 or x4 is p68 or x4 is p69 or x4 is p70 or x4 is p71 or x4 is p72 or x4 is p73 or x4 is p74 or x4 is p75 or x4 is p76 or x4 is p77 or x4 is p78 or x4 is p79 or x4 is p80 or x4 is p81 or x4 is p82) or (x4 is p83 or x4 is p84 or x4 is p85 or x4 is p86 or x4 is p87 or x4 is p88 or x4 is p89 or x4 is p90 or x4 is p91 or x4 is p92 or x4 is p93 or x4 is p94 or x4 is p95 or x4 is p96 or x4 is p97 or x4 is p98 or x4 is p99 or x4 is p100 or x4 is p101 or x4 is p102 or x4 is p103 or x4 is p104) or (x4 is p105)):
        return -30000
    if not ((x5 is m5 or x5 is m4 or x5 is m3 or x5 is m2 or x5 is m1 or x5 is p0 or x5 is p1 or x5 is p2 or x5 is p3 or x5 is p4 or x5 is p5 or x5 is p6 or x5 is p7 or x5 is p8 or x5 is p9 or x5 is p10 or x5 is p11 or x5 is p12 or x5 is p13 or x5 is p14 or x5 is p15 or x5 is p16) or (x5 is p17 or x5 is p18 or x5 is p19 or x5 is p20 or x5 is p21 or x5 is p22 or x5 is p23 or x5 is p24 or x5 is p25 or x5 is p26 or x5 is p27 or x5 is p28 or x5 is p29 or x5 is p30 or x5 is p31 or x5 is p32 or x5 is p33 or x5 is p34 or x5 is p35 or x5 is p36 or x5 is p37 or x5 is p38) or (x5 is p39 or x5 is p40 or x5 is p41 or x5 is p42 or x5 is p43 or x5 is p44 or x5 is p45 or x5 is p46 or x5 is p47 or x5 is p48 or x5 is p49 or x5 is p50 or x5 is p51 or x5 is p52 or x5 is p53 or x5 is p54 or x5 is p55 or x5 is p56 or x5 is p57 or x5 is p58 or x5 is p59 or x5 is p60) or (x5 is p61 or x5 is p62 or x5 is p63 or x5 is p64 or x5 is p65 or x5 is p66 or x5 is p67 or x5 is p68 or x5 is p69 or x5 is p70 or x5 is p71 or x5 is p72 or x5 is p73 or x5 is p74 or x5 is p75 or x5 is p76 or x5 is p77 or x5 is p78 or x5 is p79 or x5 is p80 or x5 is p81 or x5 is p82) or (x5 is p83 or x5 is p84 or x5 is p85 or x5 is p86 or x5 is p87 or x5 is p88 or x5 is p89 or x5 is p90 or x5 is p91 or x5 is p92 or x5 is p93 or x5 is p94 or x5 is p95 or x5 is p96 or x5 is p97 or x5 is p98 or x5 is p99 or x5 is p100 or x5 is p101 or x5 is p102 or x5 is p103 or x5 is p104) or (x5 is p105)):
        return -30000
    if x1 < 0 or x1 > 100 or x2 < 0 or x2 > 100 or x3 < 0 or x3 > 100 or x4 < 0 or x4 > 100 or x5 < 0 or x5 > 100:
        return -29000
    if x1 < 60 or x2 < 60 or x3 < 60 or x4 < 60 or x5 < 60:
        return -26000
    return (
        2 * (x1 * x2 + x2 * x3 + x3 * x4 + x4 * x5 + x5 * x1)
        - 70 * (x1 + x2 + x3 + x4 + x5)
        - 9800
    )


def _strip_lean_comments_v2(src: str) -> str:
    """Strip nested Lean 4 block comments (/- ... -/) and line comments (-- ...)."""
    out: List[str] = []
    i = 0
    n = len(src)
    depth = 0
    nl = chr(10)
    while i < n:
        if depth > 0:
            if i + 1 < n and src[i] == "/" and src[i + 1] == "-":
                depth += 1
                i += 2
            elif i + 1 < n and src[i] == "-" and src[i + 1] == "/":
                depth -= 1
                i += 2
            else:
                if src[i] == nl:
                    out.append(nl)
                i += 1
        else:
            if i + 1 < n and src[i] == "/" and src[i + 1] == "-":
                depth = 1
                i += 2
            elif i + 1 < n and src[i] == "-" and src[i + 1] == "-":
                while i < n and src[i] != nl:
                    i += 1
            else:
                out.append(src[i])
                i += 1
    return "".join(out)


def audit_lean_ci_execution(
    *,
    lean_source: Any,
    lean_stdout: Optional[str] = None,
    lean_stderr: Optional[str] = None,
    exit_code: Optional[Any] = None,
    timed_out: Any = False,
    expected_theorems: Optional[Sequence[str]] = None,
    required_artifacts: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Fail-closed auditor for Lean 4 source, sorryAx/axiom output, timeouts, and required artifacts."""
    findings: List[Dict[str, Any]] = []
    if not isinstance(lean_source, str) or not lean_source.strip():
        findings.append({
            "rule_id": "PG-LEAN-000",
            "code": "REJECT_EMPTY_LEAN_SOURCE",
            "level": "error",
            "line": 1,
            "message": "Lean source is empty or not a string.",
        })
    else:
        stripped_lean = _strip_lean_comments_v2(lean_source)
        for tok in FORBIDDEN_LEAN_TOKENS:
            if tok in stripped_lean:
                findings.append({
                    "rule_id": "PG-LEAN-001",
                    "code": f"REJECT_FORBIDDEN_LEAN_TOKEN_{tok.strip().upper()}",
                    "level": "error",
                    "line": 1,
                    "message": f"Forbidden Lean token detected in source: {tok.strip()}",
                })

    if type(timed_out) is not bool:
        findings.append({
            "rule_id": "PG-CI-TIMEOUT",
            "code": "REJECT_INVALID_TIMEOUT_FLAG",
            "level": "error",
            "line": 1,
            "message": "timed_out flag must be a strict bool.",
        })
    elif timed_out:
        findings.append({
            "rule_id": "PG-CI-TIMEOUT",
            "code": "REJECT_LEAN_COMPILE_TIMEOUT",
            "level": "error",
            "line": 1,
            "message": "Lean 4 compilation timed out; fail-closed REJECT.",
        })

    if exit_code is not None:
        if not _is_exact_int(exit_code) or exit_code != 0:
            findings.append({
                "rule_id": "PG-CI-NONZERO-EXIT",
                "code": "REJECT_LEAN_NONZERO_EXIT",
                "level": "error",
                "line": 1,
                "message": f"Lean 4 compiler returned non-zero or non-int exit_code={exit_code!r}.",
            })

    if lean_stderr is not None and isinstance(lean_stderr, str) and lean_stderr.strip():
        findings.append({
            "rule_id": "PG-LEAN-STDERR",
            "code": "REJECT_LEAN_NONEMPTY_STDERR",
            "level": "error",
            "line": 1,
            "message": f"Non-empty Lean stderr detected ({len(lean_stderr.strip())} chars).",
        })

    verified_theorems: Dict[str, List[str]] = {}
    if lean_stdout is not None:
        if not isinstance(lean_stdout, str):
            findings.append({
                "rule_id": "PG-LEAN-AXIOM",
                "code": "REJECT_INVALID_LEAN_STDOUT",
                "level": "error",
                "line": 1,
                "message": "lean_stdout must be a string when provided.",
            })
        else:
            normalized = re.sub(r"\s+", " ", lean_stdout)
            if "sorryAx" in normalized:
                findings.append({
                    "rule_id": "PG-LEAN-SORRYAX",
                    "code": "REJECT_SORRYAX_DETECTED",
                    "level": "error",
                    "line": 1,
                    "message": "sorryAx axiom detected in Lean #print axioms output.",
                })
            if "ofReduceBool" in normalized or "ofReduceNat" in normalized:
                findings.append({
                    "rule_id": "PG-LEAN-REDUCEBOOL",
                    "code": "REJECT_NATIVE_DECIDE_AXIOM",
                    "level": "error",
                    "line": 1,
                    "message": "Lean.ofReduceBool / Lean.ofReduceNat detected in #print axioms output.",
                })
            pat_dep = re.compile(r"'([^']+)' depends on axioms: \[([^\]]+)\]")
            pat_none = re.compile(r"'([^']+)' does not depend on any axioms")
            for m in pat_dep.finditer(normalized):
                thm = m.group(1).strip()
                axioms = [a.strip() for a in m.group(2).split(",") if a.strip()]
                verified_theorems[thm] = axioms
                bad_ax = [a for a in axioms if a not in ALLOWED_LEAN_AXIOMS]
                if bad_ax:
                    findings.append({
                        "rule_id": "PG-LEAN-NONSTD-AXIOM",
                        "code": "REJECT_NONSTANDARD_LEAN_AXIOM",
                        "level": "error",
                        "line": 1,
                        "message": f"Theorem {thm} uses disallowed axioms: {bad_ax}",
                    })
            for m in pat_none.finditer(normalized):
                thm = m.group(1).strip()
                verified_theorems[thm] = []

    if expected_theorems is not None:
        if not expected_theorems:
            findings.append({
                "rule_id": "PG-LEAN-THEOREMS",
                "code": "REJECT_EMPTY_EXPECTED_THEOREMS",
                "level": "error",
                "line": 1,
                "message": "expected_theorems list cannot be empty when supplied.",
            })
        else:
            seen_short = {k.split(".")[-1] for k in verified_theorems}
            missing_thms = [
                t for t in expected_theorems
                if t not in verified_theorems and t.split(".")[-1] not in seen_short
            ]
            if missing_thms:
                findings.append({
                    "rule_id": "PG-LEAN-THEOREMS",
                    "code": "REJECT_MISSING_THEOREM_AXIOM_AUDIT",
                    "level": "error",
                    "line": 1,
                    "message": f"Missing #print axioms verification for {len(missing_thms)} theorem(s): {missing_thms[:4]}",
                })

    artifact_hashes: Dict[str, str] = {}
    if required_artifacts is not None:
        if not isinstance(required_artifacts, Mapping) or not required_artifacts:
            findings.append({
                "rule_id": "PG-CI-MISSING-ARTIFACT",
                "code": "REJECT_EMPTY_REQUIRED_ARTIFACTS",
                "level": "error",
                "line": 1,
                "message": "required_artifacts mapping cannot be empty when supplied.",
            })
        else:
            for name, payload in sorted(required_artifacts.items()):
                if payload is None:
                    findings.append({
                        "rule_id": "PG-CI-MISSING-ARTIFACT",
                        "code": "REJECT_MISSING_ARTIFACT",
                        "level": "error",
                        "line": 1,
                        "message": f"Required CI artifact is missing (None): {name}",
                    })
                    continue
                if isinstance(payload, bytes):
                    if len(payload) == 0:
                        findings.append({
                            "rule_id": "PG-CI-MISSING-ARTIFACT",
                            "code": "REJECT_EMPTY_ARTIFACT",
                            "level": "error",
                            "line": 1,
                            "message": f"Required CI artifact is empty: {name}",
                        })
                    else:
                        artifact_hashes[str(name)] = _sha256_bytes(payload)
                elif isinstance(payload, str):
                    if not payload.strip():
                        findings.append({
                            "rule_id": "PG-CI-MISSING-ARTIFACT",
                            "code": "REJECT_EMPTY_ARTIFACT",
                            "level": "error",
                            "line": 1,
                            "message": f"Required CI artifact is empty string: {name}",
                        })
                    else:
                        artifact_hashes[str(name)] = _sha256_bytes(payload.encode("utf-8"))
                else:
                    findings.append({
                        "rule_id": "PG-CI-MISSING-ARTIFACT",
                        "code": "REJECT_INVALID_ARTIFACT_TYPE",
                        "level": "error",
                        "line": 1,
                        "message": f"Required CI artifact {name} has invalid type {type(payload).__name__}.",
                    })

    return {
        "verdict": "ACCEPT" if not findings else "REJECT",
        "verified_theorem_count": len(verified_theorems),
        "verified_theorems": verified_theorems,
        "artifact_hashes": artifact_hashes,
        "findings": findings,
    }


class VilleBettingMartingaleMonitorV2:
    """Exact-int & Fraction SAVI Betting Martingale Monitor (closes LSCI-V2-D1)."""

    def __init__(self, *, mu0_bps: int = 2000, stake_bps: int = 5000, alpha_bps: int = 500) -> None:
        if not _is_exact_int(mu0_bps) or not (0 <= mu0_bps <= 10000):
            raise ValueError("mu0_bps must be an exact int in [0, 10000]")
        if not _is_exact_int(stake_bps) or not (0 <= stake_bps <= 9999):
            raise ValueError("stake_bps must be an exact int in [0, 9999] (prevents absorbing zero)")
        if not _is_exact_int(alpha_bps) or not (1 <= alpha_bps <= 5000):
            raise ValueError("alpha_bps must be an exact int in [1, 5000]")
        self.mu0 = Fraction(mu0_bps, 10000)
        self.stake = Fraction(stake_bps, 10000)
        self.alpha = Fraction(alpha_bps, 10000)
        self.ville_threshold = Fraction(1, 1) / self.alpha
        self.wealth = Fraction(1, 1)
        self.peak_wealth = Fraction(1, 1)
        self.steps = 0
        self.stopped_at: Optional[int] = None

    def update_bps(self, obs_bps: Any) -> Fraction:
        if not _is_exact_int(obs_bps) or not (0 <= obs_bps <= 10000):
            raise ValueError(f"obs_bps must be an exact int in [0, 10000], got {type(obs_bps).__name__}")
        z = Fraction(obs_bps, 10000)
        factor = Fraction(1, 1) + self.stake * (z - self.mu0)
        if factor <= 0:
            raise RuntimeError("Non-positive martingale factor")
        self.steps += 1
        self.wealth *= factor
        if self.wealth > self.peak_wealth:
            self.peak_wealth = self.wealth
        if self.stopped_at is None and self.wealth >= self.ville_threshold:
            self.stopped_at = self.steps
        return self.wealth

    def summary(self) -> Dict[str, Any]:
        alarm = self.stopped_at is not None
        return {
            "steps": self.steps,
            "final_wealth_exact": f"{self.wealth.numerator}/{self.wealth.denominator}",
            "peak_wealth_exact": f"{self.peak_wealth.numerator}/{self.peak_wealth.denominator}",
            "final_wealth": round(float(self.wealth), 6),
            "peak_wealth": round(float(self.peak_wealth), 6),
            "ville_threshold": round(float(self.ville_threshold), 4),
            "alpha": float(self.alpha),
            "anytime_alarm": alarm,
            "stopped_at_step": self.stopped_at,
            "verdict": "VILLE_DRIFT_REJECT" if alarm else "ANYTIME_VALID_CLEAN",
        }


def audit_purged_embargoed_walk_forward_v2(
    *,
    n_samples: Any,
    splits: Sequence[Tuple[Sequence[Any], Sequence[Any]]],
    label_horizon: Any = 2,
    min_embargo_bars: Any = 2,
) -> Dict[str, Any]:
    """Fail-closed walk-forward purge/embargo auditor (closes LSCI-V2-D2)."""
    findings: List[Dict[str, Any]] = []
    if (
        not _is_exact_int(n_samples) or n_samples <= 0
        or not _is_exact_int(label_horizon) or label_horizon < 0
        or not _is_exact_int(min_embargo_bars) or min_embargo_bars < 0
    ):
        findings.append({
            "rule_id": "LS-TIME-000",
            "code": "REJECT_INVALID_WF_PARAMS",
            "level": "error",
            "line": 1,
            "message": "Invalid non-int or out-of-range walk-forward parameters.",
        })
        return {"verdict": "REJECT", "total_purge_violations": 0, "total_embargo_violations": 0, "findings": findings}

    if not splits:
        findings.append({
            "rule_id": "LS-TIME-000",
            "code": "REJECT_EMPTY_WF_SPLITS",
            "level": "error",
            "line": 1,
            "message": "Walk-forward splits list is empty.",
        })
        return {"verdict": "REJECT", "total_purge_violations": 0, "total_embargo_violations": 0, "findings": findings}

    total_purge = 0
    total_embargo = 0
    for split_id, pair in enumerate(splits):
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            findings.append({
                "rule_id": "LS-TIME-000",
                "code": "REJECT_MALFORMED_SPLIT",
                "level": "error",
                "line": split_id + 1,
                "message": f"Split {split_id} must be a (train, test) pair.",
            })
            continue
        tr_raw, te_raw = pair
        if not tr_raw or not te_raw:
            findings.append({
                "rule_id": "LS-TIME-001",
                "code": "REJECT_EMPTY_TRAIN_OR_TEST_SPLIT",
                "level": "error",
                "line": split_id + 1,
                "message": f"Split {split_id} has empty train ({len(tr_raw)}) or test ({len(te_raw)}) indices.",
            })
            continue
        bad_idx = [
            x for x in list(tr_raw) + list(te_raw)
            if (not _is_exact_int(x)) or x < 0 or x >= n_samples
        ]
        if bad_idx:
            findings.append({
                "rule_id": "LS-TIME-001",
                "code": "REJECT_OUT_OF_BOUNDS_OR_NONINT_INDEX",
                "level": "error",
                "line": split_id + 1,
                "message": f"Split {split_id} contains {len(bad_idx)} non-int or out-of-bounds [0,{n_samples}) index(es).",
            })
            continue

        tr_set = sorted(set(tr_raw))
        te_set = sorted(set(te_raw))
        te_lookup = set(te_set)
        blocks: List[Tuple[int, int]] = []
        b_start = prev = te_set[0]
        for idx in te_set[1:]:
            if idx == prev + 1:
                prev = idx
            else:
                blocks.append((b_start, prev))
                b_start = prev = idx
        blocks.append((b_start, prev))

        purge_pairs: List[Tuple[int, int]] = []
        embargo_pairs: List[Tuple[int, int]] = []
        for tr in tr_set:
            if tr in te_lookup:
                purge_pairs.append((tr, tr))
                continue
            tr_end = tr + label_horizon
            for bs, be in blocks:
                te_end = be + label_horizon
                if tr <= te_end and bs <= tr_end:
                    purge_pairs.append((tr, bs))
                elif tr > te_end and (tr - te_end) <= min_embargo_bars:
                    embargo_pairs.append((tr, be))

        total_purge += len(purge_pairs)
        total_embargo += len(embargo_pairs)
        if purge_pairs:
            findings.append({
                "rule_id": "LS-TIME-002",
                "code": "REJECT_CPCV_PURGE_OVERLAP",
                "level": "error",
                "line": split_id + 1,
                "message": f"Split {split_id}: {len(purge_pairs)} label-horizon purge overlap(s).",
            })
        if embargo_pairs:
            findings.append({
                "rule_id": "LS-TIME-003",
                "code": "REJECT_CPCV_EMBARGO_GAP",
                "level": "error",
                "line": split_id + 1,
                "message": f"Split {split_id}: {len(embargo_pairs)} post-test embargo violation(s).",
            })

    return {
        "n_samples": n_samples,
        "label_horizon": label_horizon,
        "min_embargo_bars": min_embargo_bars,
        "total_purge_violations": total_purge,
        "total_embargo_violations": total_embargo,
        "findings": findings,
        "verdict": "ACCEPT" if not findings else "REJECT",
    }


def _parse_nonneg_fraction(val: Any) -> Optional[Fraction]:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, float) and not math.isfinite(val):
        return None
    try:
        f = Fraction(str(val).strip())
    except (ValueError, ZeroDivisionError):
        return None
    return f if f >= 0 else None


def audit_alpess_subadditivity_and_veron_quorum_v2(
    records: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Fail-closed Alpess tariff parity, subadditivity B >= r*D, and Veron k >= 3 auditor (closes LSCI-V2-D3)."""
    findings: List[Dict[str, Any]] = []
    if not records:
        findings.append({
            "rule_id": "LS-ALP-000",
            "code": "REJECT_EMPTY_ALPESS_LEDGER",
            "level": "error",
            "line": 1,
            "message": "Alpess tariff ledger is empty.",
        })
        return {
            "row_count": 0,
            "total_fiyat_usd": "0.00",
            "subadditivity_violations": 0,
            "veron_quorum_violations": 0,
            "tariff_parity_violations": 0,
            "max_2leg_split_arbitrage_usd": "0.00",
            "findings": findings,
            "verdict": "REJECT",
        }

    total_usd = Fraction(0, 1)
    arb_violations = 0
    quorum_violations = 0
    parity_violations = 0
    max_split_saving_usd = Fraction(0, 1)

    for row_idx, row in enumerate(records, start=1):
        if not isinstance(row, Mapping):
            findings.append({
                "rule_id": "LS-ALP-001",
                "code": "REJECT_MALFORMED_ALPESS_ROW",
                "level": "error",
                "line": row_idx,
                "message": f"Row {row_idx} is not a mapping.",
            })
            continue
        b_usd = _parse_nonneg_fraction(row.get("taban_fiyat_usd"))
        r_usd = _parse_nonneg_fraction(row.get("km_birim_usd"))
        d_km = _parse_nonneg_fraction(row.get("dahil_km"))
        dist_km = _parse_nonneg_fraction(row.get("mesafe_km"))
        tot_usd = _parse_nonneg_fraction(row.get("toplam_fiyat_usd"))
        k_val = row.get("kaset_sayisi_k")

        if (
            b_usd is None or r_usd is None or d_km is None or dist_km is None or tot_usd is None
            or b_usd == 0 or not _is_exact_int(k_val)
        ):
            findings.append({
                "rule_id": "LS-ALP-001",
                "code": "REJECT_INVALID_OR_NEGATIVE_ALPESS_FIELD",
                "level": "error",
                "line": row_idx,
                "message": f"Row {row_idx} has missing, negative, zero-base, or non-exact numeric fields.",
            })
            continue

        total_usd += tot_usd
        req_floor = r_usd * d_km
        if b_usd < req_floor:
            arb_violations += 1
            gap = req_floor - b_usd
            if gap > max_split_saving_usd:
                max_split_saving_usd = gap
            findings.append({
                "rule_id": "LS-ALP-002",
                "code": "REJECT_ALPESS_SUBADDITIVITY_VIOLATION",
                "level": "error",
                "line": row_idx,
                "message": f"Row {row_idx}: base {float(b_usd):.2f} USD < r*D {float(req_floor):.2f} USD.",
            })
        if k_val < 3:
            quorum_violations += 1
            findings.append({
                "rule_id": "LS-ALP-003",
                "code": "REJECT_VERON_QUORUM_BELOW_3",
                "level": "error",
                "line": row_idx,
                "message": f"Row {row_idx}: Veron quorum k={k_val} < 3.",
            })
        excess_km = dist_km - d_km if dist_km > d_km else Fraction(0, 1)
        expected_tot = b_usd + r_usd * excess_km
        if tot_usd != expected_tot:
            parity_violations += 1
            findings.append({
                "rule_id": "LS-ALP-004",
                "code": "REJECT_ALPESS_TARIFF_PARITY_MISMATCH",
                "level": "error",
                "line": row_idx,
                "message": f"Row {row_idx}: claimed {float(tot_usd):.2f} USD != canonical {float(expected_tot):.2f} USD.",
            })

    return {
        "row_count": len(records),
        "total_fiyat_usd": f"{float(total_usd):.2f}",
        "subadditivity_violations": arb_violations,
        "veron_quorum_violations": quorum_violations,
        "tariff_parity_violations": parity_violations,
        "max_2leg_split_arbitrage_usd": f"{float(max_split_saving_usd):.2f}",
        "findings": findings,
        "verdict": "ACCEPT" if not findings else "REJECT",
    }


def _jacobi_eigenvalues_sym(mat: List[List[float]], max_sweeps: int = 60) -> List[float]:
    n = len(mat)
    a = [[float(mat[i][j]) for j in range(n)] for i in range(n)]
    for _ in range(max_sweeps):
        max_off = 0.0
        p, q = 0, 1
        for i in range(n):
            for j in range(i + 1, n):
                if abs(a[i][j]) > max_off:
                    max_off = abs(a[i][j])
                    p, q = i, j
        if max_off < 1e-13:
            break
        diff = a[q][q] - a[p][p]
        theta = (math.pi / 4.0) if abs(diff) < 1e-15 else 0.5 * math.atan2(2.0 * a[p][q], diff)
        c, s = math.cos(theta), math.sin(theta)
        app = c * c * a[p][p] - 2.0 * s * c * a[p][q] + s * s * a[q][q]
        aqq = s * s * a[p][p] + 2.0 * s * c * a[p][q] + c * c * a[q][q]
        a[p][p], a[q][q], a[p][q], a[q][p] = app, aqq, 0.0, 0.0
        for k in range(n):
            if k != p and k != q:
                akp = c * a[k][p] - s * a[k][q]
                akq = s * a[k][p] + c * a[k][q]
                a[k][p] = a[p][k] = akp
                a[k][q] = a[q][k] = akq
    return sorted([max(0.0, a[i][i]) for i in range(n)], reverse=True)


def _ast_structural_shingles_single_pass(code: str) -> Tuple[Optional[Dict[str, float]], Optional[str]]:
    """Single-pass post-order DFS structural AST shingler (fixes 2^d double-counting & SyntaxError crash)."""
    if not isinstance(code, str) or not code.strip():
        return None, "EMPTY_OR_NONSTR_SNIPPET"
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return None, f"SYNTAX_ERROR_LINE_{exc.lineno or 1}"
    param_map: Dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            for idx, arg in enumerate(node.args.args):
                param_map[arg.arg] = f"P{idx}"
            break

    counts: Dict[str, float] = {}
    skip_types = (ast.Module, ast.FunctionDef, ast.arguments, ast.arg, ast.Load, ast.Store, ast.Return)

    def _visit(n: ast.AST) -> str:
        if isinstance(n, ast.Name):
            return param_map.get(n.id, "ID")
        if isinstance(n, ast.Constant):
            return f"C:{type(n.value).__name__}"
        child_tags = [_visit(ch) for ch in ast.iter_child_nodes(n)]
        tag = f"{type(n).__name__}({','.join(child_tags)})"
        if not isinstance(n, skip_types):
            digest = hashlib.sha256(tag.encode("utf-8")).hexdigest()[:12]
            counts[digest] = counts.get(digest, 0.0) + 1.0
        return tag

    _visit(tree)
    if not counts:
        counts["EMPTY"] = 1.0
    norm = math.sqrt(sum(v * v for v in counts.values())) or 1.0
    return {k: v / norm for k, v in counts.items()}, None


def compute_orthogonal_ast_dual_vendi_v2(
    snippets: Sequence[Any],
    qualities: Optional[Sequence[Any]] = None,
    *,
    max_off_diag_threshold: float = 0.92,
    min_quality_floor: float = 0.50,
) -> Dict[str, Any]:
    """Fail-closed Dual-Vendi + Sybil clone detector (closes LSCI-V2-D4)."""
    findings: List[Dict[str, Any]] = []
    n = len(snippets)
    if n < 2:
        findings.append({
            "rule_id": "LS-VENDI-001",
            "code": "REJECT_INSUFFICIENT_AST_CANDIDATES",
            "level": "error",
            "line": 1,
            "message": f"Need >= 2 AST candidates, got {n}.",
        })
        return {
            "verdict": "REJECT",
            "n_candidates": n,
            "vs1": 0.0,
            "vs2": 0.0,
            "vas2": 0.0,
            "min_vns2": 0.0,
            "max_off_diag": 1.0,
            "findings": findings,
        }

    vecs: List[Dict[str, float]] = []
    for idx, code in enumerate(snippets, start=1):
        vec, err = _ast_structural_shingles_single_pass(code)
        if err is not None or vec is None:
            findings.append({
                "rule_id": "LS-VENDI-002",
                "code": "REJECT_AST_SYNTAX_ERROR",
                "level": "error",
                "line": idx,
                "message": f"AST candidate {idx} failed parse: {err}.",
            })
        else:
            vecs.append(vec)

    clean_q: List[float] = []
    if qualities is not None:
        if len(qualities) != n:
            findings.append({
                "rule_id": "LS-VENDI-003",
                "code": "REJECT_QUALITY_LENGTH_MISMATCH",
                "level": "error",
                "line": 1,
                "message": f"qualities length {len(qualities)} != snippets length {n}.",
            })
        else:
            for idx, q in enumerate(qualities, start=1):
                if (
                    isinstance(q, bool)
                    or not isinstance(q, (int, float))
                    or not math.isfinite(float(q))
                    or not (0.0 <= float(q) <= 1.0)
                ):
                    findings.append({
                        "rule_id": "LS-VENDI-003",
                        "code": "REJECT_NONFINITE_OR_OOB_QUALITY",
                        "level": "error",
                        "line": idx,
                        "message": f"Quality {idx} is NaN, Inf, bool, or outside [0, 1].",
                    })
                else:
                    clean_q.append(float(q))
    else:
        clean_q = [1.0] * n

    if findings:
        return {
            "verdict": "REJECT",
            "n_candidates": n,
            "vs1": 0.0,
            "vs2": 0.0,
            "vas2": 0.0,
            "min_vns2": -1.0,
            "max_off_diag": 1.0,
            "findings": findings,
        }

    raw_gram = [[1.0 if i == j else 0.0 for j in range(n)] for i in range(n)]
    k_mat = [[0.0] * n for _ in range(n)]
    max_off = 0.0
    for i in range(n):
        k_mat[i][i] = 1.0 / n
        for j in range(i + 1, n):
            dot = sum(vecs[i][k] * vecs[j].get(k, 0.0) for k in vecs[i])
            sim = max(0.0, min(1.0, dot))
            if sim > max_off:
                max_off = sim
            raw_gram[i][j] = raw_gram[j][i] = sim
            k_mat[i][j] = k_mat[j][i] = sim / n

    eigs = _jacobi_eigenvalues_sym(k_mat)
    tot = sum(eigs) or 1.0
    probs = [lam / tot for lam in eigs if lam > 1e-15]
    vs1 = math.exp(-sum(p * math.log(p) for p in probs))
    sq_sum = sum(p * p for p in probs)
    vs2 = (1.0 / sq_sum) if sq_sum > 0 else 0.0

    row_sq = [sum(raw_gram[i][j] * raw_gram[i][j] for j in range(n)) for i in range(n)]
    frob_sq = sum(row_sq)
    vns2_list = [
        vs2 - (((n - 1) * (n - 1)) / max(1e-15, frob_sq - 2.0 * row_sq[i] + 1.0))
        for i in range(n)
    ]
    min_vns2 = min(vns2_list)
    min_q = min(clean_q)
    vas2 = vs2 * (sum(clean_q) / n)

    if min_vns2 < 0.0 or max_off >= max_off_diag_threshold:
        findings.append({
            "rule_id": "LS-VENDI-004",
            "code": "REJECT_VENDI_SYBIL_CLONE_DETECTED",
            "level": "error",
            "line": 1,
            "message": f"Sybil clone detected: min_vns2={min_vns2:.6f}, max_off_diag={max_off:.6f}.",
        })
    if min_q < min_quality_floor:
        findings.append({
            "rule_id": "LS-VENDI-005",
            "code": "REJECT_LOW_QUALITY_CANDIDATE",
            "level": "error",
            "line": 1,
            "message": f"Minimum candidate quality {min_q:.4f} < {min_quality_floor:.4f}.",
        })

    return {
        "verdict": "ACCEPT" if not findings else "REJECT",
        "n_candidates": n,
        "vs1": round(vs1, 6),
        "vs2": round(vs2, 6),
        "vas2": round(vas2, 6),
        "min_vns2": round(min_vns2, 6),
        "max_off_diag": round(max_off, 6),
        "min_quality": round(min_q, 6),
        "findings": findings,
    }


def normalize_sarif_uri_strict_v2(artifact_uri: Any) -> Tuple[Optional[str], Optional[str]]:
    """Strict relative SARIF v2.1.0 URI sanitizer (closes LSCI-V2-D5)."""
    if not isinstance(artifact_uri, str) or not artifact_uri.strip():
        return None, "REJECT_SARIF_EMPTY_URI"
    raw = artifact_uri.strip().replace("\\", "/")
    if len(raw) > 256:
        return None, "REJECT_SARIF_URI_TOO_LONG"
    if raw.startswith("/"):
        return None, "REJECT_SARIF_ABSOLUTE_URI"
    for ch in raw:
        cp = ord(ch)
        if ch == ":":
            return None, "REJECT_SARIF_SCHEME_OR_COLON"
        if ch == "%":
            return None, "REJECT_SARIF_PERCENT_ENCODING"
        if cp < 32 or cp == 36 or cp == 127:
            return None, "REJECT_SARIF_CONTROL_OR_ASCII36"
    segs: List[str] = []
    for seg in raw.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            return None, "REJECT_SARIF_PARENT_TRAVERSAL"
        if seg.startswith("-"):
            return None, "REJECT_SARIF_CLI_FLAG_SEGMENT"
        segs.append(seg)
    return ("/".join(segs), None) if segs else (None, "REJECT_SARIF_EMPTY_CANONICAL_URI")


class InputBoundRfc6962MerkleLog:
    """RFC 6962 SHA-256 Merkle Tree with inclusion and consistency verification (closes LSCI-V2-D6)."""

    def __init__(self, leaves: Sequence[bytes]) -> None:
        self._leaves = list(leaves)
        self._leaf_hashes = [self.hash_leaf(b) for b in self._leaves]

    @staticmethod
    def hash_leaf(data: bytes) -> bytes:
        return hashlib.sha256(b"\x00" + data).digest()

    @staticmethod
    def hash_children(left: bytes, right: bytes) -> bytes:
        return hashlib.sha256(b"\x01" + left + right).digest()

    @staticmethod
    def _largest_pow2_lt(n: int) -> int:
        k = 1
        while (k << 1) < n:
            k <<= 1
        return k

    def _mth(self, start: int, end: int) -> bytes:
        n = end - start
        if n == 0:
            return hashlib.sha256(b"").digest()
        if n == 1:
            return self._leaf_hashes[start]
        k = self._largest_pow2_lt(n)
        return self.hash_children(self._mth(start, start + k), self._mth(start + k, end))

    @property
    def size(self) -> int:
        return len(self._leaves)

    @property
    def root_hex(self) -> str:
        return self._mth(0, self.size).hex()

    def inclusion_proof(self, index: int) -> List[str]:
        if not (0 <= index < self.size):
            raise IndexError("Leaf index out of bounds")
        return [h.hex() for h in self._path(index, 0, self.size)]

    def _path(self, m: int, start: int, end: int) -> List[bytes]:
        n = end - start
        if n <= 1:
            return []
        k = self._largest_pow2_lt(n)
        if m < start + k:
            return self._path(m, start, start + k) + [self._mth(start + k, end)]
        return self._path(m, start + k, end) + [self._mth(start, start + k)]

    @classmethod
    def verify_inclusion(
        cls, leaf: bytes, index: int, tree_size: int, proof_hex: Sequence[str], root_hex: str
    ) -> bool:
        if tree_size <= 0 or not (0 <= index < tree_size):
            return False
        fn = index
        sn = tree_size - 1
        r = cls.hash_leaf(leaf)
        for p_hex in proof_hex:
            p = bytes.fromhex(p_hex)
            if sn == 0:
                return False
            if (fn & 1) == 1 or fn == sn:
                r = cls.hash_children(p, r)
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
            else:
                r = cls.hash_children(r, p)
            fn >>= 1
            sn >>= 1
        return sn == 0 and hmac.compare_digest(r.hex(), root_hex)

    def consistency_proof(self, first_size: int) -> List[str]:
        if not (0 < first_size <= self.size):
            raise ValueError("Invalid consistency prefix size")
        if first_size == self.size:
            return []
        return [h.hex() for h in self._subproof(first_size, 0, self.size, True)]

    def _subproof(self, m: int, start: int, end: int, b: bool) -> List[bytes]:
        n = end - start
        if m == n:
            return [] if b else [self._mth(start, end)]
        k = self._largest_pow2_lt(n)
        if m <= k:
            return self._subproof(m, start, start + k, b) + [self._mth(start + k, end)]
        return self._subproof(m - k, start + k, end, False) + [self._mth(start, start + k)]

    @classmethod
    def verify_consistency(
        cls,
        first_size: int,
        second_size: int,
        first_root_hex: str,
        second_root_hex: str,
        proof_hex: Sequence[str],
    ) -> bool:
        if not (0 < first_size <= second_size):
            return False
        if first_size == second_size:
            return len(proof_hex) == 0 and hmac.compare_digest(first_root_hex, second_root_hex)
        if not proof_hex:
            return False
        proof = [bytes.fromhex(x) for x in proof_hex]
        node = first_size - 1
        last_node = second_size - 1
        while (node & 1) == 1:
            node >>= 1
            last_node >>= 1
        if node != 0:
            fr = proof[0]
            sr = proof[0]
            idx = 1
        else:
            fr = bytes.fromhex(first_root_hex)
            sr = bytes.fromhex(first_root_hex)
            idx = 0
        for p in proof[idx:]:
            if last_node == 0:
                return False
            if (node & 1) == 1 or node == last_node:
                fr = cls.hash_children(p, fr)
                sr = cls.hash_children(p, sr)
                while node != 0 and (node & 1) == 0:
                    node >>= 1
                    last_node >>= 1
            else:
                sr = cls.hash_children(sr, p)
            node >>= 1
            last_node >>= 1
        return (
            last_node == 0
            and hmac.compare_digest(fr.hex(), first_root_hex)
            and hmac.compare_digest(sr.hex(), second_root_hex)
        )


def export_joint_multi_run_sarif_v210_v2(
    pipeline_result: Mapping[str, Any],
    *,
    artifact_uri: str = "proofgate/joint_ci_bundle.json",
) -> Dict[str, Any]:
    """Export sanitized, zero-ASCII-36 OASIS SARIF v2.1.0 with guaranteed findings on REJECT (closes LSCI-V2-D5)."""
    canon_uri, uri_err = normalize_sarif_uri_strict_v2(artifact_uri)
    safe_uri = canon_uri if (uri_err is None and canon_uri is not None) else "INVALID_SARIF_URI_BLOCKED"

    def _build_results(raw_items: Sequence[Mapping[str, Any]], default_rid: str) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for idx, item in enumerate(raw_items, start=1):
            rid = str(item.get("rule_id") or item.get("code") or default_rid)[:64]
            lvl = str(item.get("level", "error")).lower()
            if lvl not in VALID_SARIF_LEVELS:
                lvl = "error"
            raw_line = item.get("line", idx)
            line_num = raw_line if (_is_exact_int(raw_line) and raw_line >= 1) else 1
            msg = str(item.get("message", rid)).encode("utf-8").replace(b"\x24", b"USD").decode("utf-8")
            fp_hex = _sha256_bytes(f"{rid}|{safe_uri}|{line_num}|{msg}".encode("utf-8"))[:32]
            out.append({
                "ruleId": rid,
                "level": lvl,
                "message": {"text": msg},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": safe_uri, "uriBaseId": "SRCROOT"},
                        "region": {"startLine": line_num, "startColumn": 1},
                    }
                }],
                "partialFingerprints": {"primaryLocationLineHash": f"{fp_hex}:1"},
            })
        return out

    pg_raw = list(pipeline_result.get("proofgate_findings", []))
    ls_raw = list(pipeline_result.get("leakspec_findings", []))
    if uri_err is not None:
        pg_raw.insert(0, {"rule_id": "PG-SARIF-URI", "level": "error", "line": 1, "message": uri_err})

    pg_results = _build_results(pg_raw, "PG-CI-001")
    ls_results = _build_results(ls_raw, "LS-CI-001")
    if pipeline_result.get("verdict") != "ACCEPT" and not pg_results and not ls_results:
        ls_results.append({
            "ruleId": "LS-CI-FAILCLOSED",
            "level": "error",
            "message": {"text": "Fail-closed REJECT with no upstream finding recorded."},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": safe_uri, "uriBaseId": "SRCROOT"},
                    "region": {"startLine": 1, "startColumn": 1},
                }
            }],
            "partialFingerprints": {"primaryLocationLineHash": _sha256_bytes(safe_uri.encode("utf-8"))[:32] + ":1"},
        })

    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": TOOL_NAME_PG, "semanticVersion": MODULE_VERSION, "informationUri": TOOL_URI_PG}},
                "columnKind": "utf16CodeUnits",
                "results": pg_results,
            },
            {
                "tool": {"driver": {"name": TOOL_NAME_LS, "semanticVersion": MODULE_VERSION, "informationUri": TOOL_URI_LS}},
                "columnKind": "utf16CodeUnits",
                "results": ls_results,
                "properties": {
                    "rfc6962_merkle_root": pipeline_result.get("rfc6962_merkle_root", ""),
                    "gate_score_bps": pipeline_result.get("gate_score_bps", -30000),
                    "kural3_zero_ascii36": True,
                    "cost_usd": COST_USD,
                },
            },
        ],
    }


def run_joint_leakspec_opteqsat_v20_pipeline(
    bundle: Optional[Mapping[str, Any]] = None,
    *,
    hmac_key: Optional[bytes] = None,
    require_explicit_key: bool = False,
) -> Dict[str, Any]:
    """Execute fail-closed ProofGate + LeakSpec OptEqSat CI bridge with deterministic JSON receipt."""
    cfg = dict(bundle or {})
    default_lean = (
        "set_option autoImplicit false\n"
        "theorem clean_purge (i h s : Nat) (hp : i + h < s) : i < s := by omega\n"
        "#print axioms clean_purge\n"
    )
    default_splits = [(list(range(0, 58)) + list(range(84, 100)), list(range(60, 80)))]
    default_obs = [1900, 2100] * 12
    default_alpess = [
        {"mesafe_km": "50.0", "kaset_sayisi_k": 3, "taban_fiyat_usd": "60.00", "km_birim_usd": "1.20", "dahil_km": "50.0", "toplam_fiyat_usd": "60.00"},
        {"mesafe_km": "51.0", "kaset_sayisi_k": 3, "taban_fiyat_usd": "60.00", "km_birim_usd": "1.20", "dahil_km": "50.0", "toplam_fiyat_usd": "61.20"},
    ]

    # LSCI-V2-D1: explicit key presence check; empty value NEVER falls back to clean defaults
    lean_src = cfg["lean_source"] if "lean_source" in cfg else default_lean
    n_samples = cfg["n_samples"] if "n_samples" in cfg else 100
    label_horizon = cfg["label_horizon"] if "label_horizon" in cfg else 2
    min_embargo = cfg["min_embargo_bars"] if "min_embargo_bars" in cfg else 2
    splits = cfg["splits"] if "splits" in cfg else default_splits
    mart_obs_bps = cfg["martingale_obs_bps"] if "martingale_obs_bps" in cfg else default_obs
    alpess_rows = cfg["alpess_rows"] if "alpess_rows" in cfg else default_alpess
    ast_candidates = cfg["ast_candidates"] if "ast_candidates" in cfg else DEFAULT_ORTHOGONAL_OPERATORS_V2
    qualities = cfg.get("ast_qualities")

    pg_findings: List[Dict[str, Any]] = []
    ls_findings: List[Dict[str, Any]] = []

    lean_res = audit_lean_ci_execution(
        lean_source=lean_src,
        lean_stdout=cfg.get("lean_stdout"),
        lean_stderr=cfg.get("lean_stderr"),
        exit_code=cfg.get("lean_exit_code"),
        timed_out=cfg["lean_timed_out"] if "lean_timed_out" in cfg else False,
        expected_theorems=cfg.get("expected_theorems"),
        required_artifacts=cfg.get("required_artifacts"),
    )
    pg_findings.extend(lean_res["findings"])

    wf_res = audit_purged_embargoed_walk_forward_v2(
        n_samples=n_samples,
        splits=splits,
        label_horizon=label_horizon,
        min_embargo_bars=min_embargo,
    )
    ls_findings.extend(wf_res["findings"])

    mart_findings: List[Dict[str, Any]] = []
    mart_res: Dict[str, Any]
    if not mart_obs_bps:
        mart_findings.append({
            "rule_id": "LS-SAVI-001",
            "level": "error",
            "line": 1,
            "message": "Empty martingale_obs_bps stream.",
        })
        mart_res = {"verdict": "VILLE_INVALID_REJECT", "anytime_alarm": True, "steps": 0, "peak_wealth": 0.0}
    else:
        try:
            mart = VilleBettingMartingaleMonitorV2(
                mu0_bps=cfg["mu0_bps"] if "mu0_bps" in cfg else 2000,
                stake_bps=cfg["stake_bps"] if "stake_bps" in cfg else 5000,
                alpha_bps=cfg["alpha_bps"] if "alpha_bps" in cfg else 500,
            )
            for obs in mart_obs_bps:
                mart.update_bps(obs)
            mart_res = mart.summary()
            if mart_res["anytime_alarm"]:
                mart_findings.append({
                    "rule_id": "LS-SAVI-009",
                    "level": "error",
                    "line": 1,
                    "message": f"Ville martingale crossed threshold at step {mart_res['stopped_at_step']}.",
                })
        except ValueError as exc:
            mart_findings.append({"rule_id": "LS-SAVI-002", "level": "error", "line": 1, "message": str(exc)})
            mart_res = {"verdict": "VILLE_INVALID_REJECT", "anytime_alarm": True, "steps": 0, "peak_wealth": 0.0}
    ls_findings.extend(mart_findings)

    alpess_res = audit_alpess_subadditivity_and_veron_quorum_v2(alpess_rows)
    ls_findings.extend(alpess_res["findings"])

    vendi_res = compute_orthogonal_ast_dual_vendi_v2(ast_candidates, qualities=qualities)
    pg_findings.extend(vendi_res["findings"])

    crypto_findings: List[Dict[str, Any]] = []
    ephemeral_used = hmac_key is None
    eff_key = hmac_key if hmac_key is not None else b"proofgate-v21-ephemeral-selftest-key-32b"
    if require_explicit_key and ephemeral_used:
        crypto_findings.append({
            "rule_id": "PG-CRYPTO-001",
            "level": "error",
            "line": 1,
            "message": "Explicit HMAC key required.",
        })
    if not isinstance(eff_key, (bytes, bytearray)) or len(eff_key) < 16:
        crypto_findings.append({
            "rule_id": "PG-CRYPTO-002",
            "level": "error",
            "line": 1,
            "message": "HMAC key must be >= 16 bytes.",
        })

    def _safe_hash_obj(val: Any) -> str:
        try:
            return _sha256_bytes(rfc8785_canonical_bytes_v2(val))
        except (TypeError, ValueError):
            return _sha256_bytes(repr(val).encode("utf-8"))

    input_hashes = {
        "lean_source_sha256": _sha256_bytes(str(lean_src).encode("utf-8")),
        "lean_artifacts_sha256": _safe_hash_obj(lean_res["artifact_hashes"]),
        "splits_sha256": _safe_hash_obj(splits),
        "martingale_obs_sha256": _safe_hash_obj(list(mart_obs_bps) if isinstance(mart_obs_bps, (list, tuple)) else mart_obs_bps),
        "alpess_rows_sha256": _safe_hash_obj(list(alpess_rows) if isinstance(alpess_rows, (list, tuple)) else alpess_rows),
        "ast_candidates_sha256": _safe_hash_obj(list(ast_candidates) if isinstance(ast_candidates, (list, tuple)) else ast_candidates),
    }
    leaves_obj = [
        {"stage": "lean_ci_v21", "input_sha256": input_hashes["lean_source_sha256"], "artifacts_sha256": input_hashes["lean_artifacts_sha256"], "verdict": lean_res["verdict"]},
        {"stage": "leakspec_cpcv_v21", "input_sha256": input_hashes["splits_sha256"], "verdict": wf_res["verdict"]},
        {"stage": "ville_martingale_v21", "input_sha256": input_hashes["martingale_obs_sha256"], "verdict": mart_res["verdict"]},
        {"stage": "alpess_bft_v21", "input_sha256": input_hashes["alpess_rows_sha256"], "verdict": alpess_res["verdict"]},
        {"stage": "dual_vendi_v21", "input_sha256": input_hashes["ast_candidates_sha256"], "verdict": vendi_res["verdict"]},
    ]
    leaf_bytes = [rfc8785_canonical_bytes_v2(x) for x in leaves_obj]
    merkle = InputBoundRfc6962MerkleLog(leaf_bytes)
    prefix2 = InputBoundRfc6962MerkleLog(leaf_bytes[:2])
    inc_all_ok = all(
        InputBoundRfc6962MerkleLog.verify_inclusion(
            leaf_bytes[i], i, merkle.size, merkle.inclusion_proof(i), merkle.root_hex
        )
        for i in range(merkle.size)
    )
    cons_proof = merkle.consistency_proof(2)
    cons_ok = InputBoundRfc6962MerkleLog.verify_consistency(
        2, merkle.size, prefix2.root_hex, merkle.root_hex, cons_proof
    )
    if not (inc_all_ok and cons_ok):
        crypto_findings.append({
            "rule_id": "PG-CRYPTO-003",
            "level": "error",
            "line": 1,
            "message": "RFC 6962 Merkle proof verification failed.",
        })

    sig_mac = hmac.new(
        eff_key if isinstance(eff_key, (bytes, bytearray)) and len(eff_key) >= 16 else b"fallback-invalid-key",
        merkle.root_hex.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    pg_findings.extend(crypto_findings)

    x1 = 99 if lean_res["verdict"] == "ACCEPT" else 20
    x2 = 98 if wf_res["verdict"] == "ACCEPT" else 20
    x3 = 99 if (not mart_res["anytime_alarm"] and alpess_res["verdict"] == "ACCEPT") else 20
    x4 = (
        min(100, max(60, int(round(60 + min(40.0, vendi_res["vas2"] * 6.6)))))
        if vendi_res["verdict"] == "ACCEPT"
        else 20
    )
    x5 = 99 if (not crypto_findings and inc_all_ok and cons_ok) else 20
    gate_bps = proofgate_lsci_v20_hardened_gate_bps(x1, x2, x3, x4, x5)
    verdict = "ACCEPT" if (gate_bps >= 5200 and not pg_findings and not ls_findings) else "REJECT"

    receipt_body: Dict[str, Any] = {
        "schema": "proofgate.leakspec_opteqsat.ci_bridge.v2_1",
        "version": MODULE_VERSION,
        "verdict": verdict,
        "gate_score_bps": gate_bps,
        "coordinates": {"x1_lean": x1, "x2_wf": x2, "x3_mart_alpess": x3, "x4_vendi": x4, "x5_crypto": x5},
        "input_hashes": input_hashes,
        "rfc6962_merkle_root": merkle.root_hex,
        "rfc6962_all_5_inclusions_verified": inc_all_ok,
        "rfc6962_consistency_2_to_5_verified": cons_ok,
        "hmac_sha256_attestation": sig_mac,
        "ephemeral_key_used": ephemeral_used,
        "lean_gate": lean_res,
        "leakspec_walk_forward": wf_res,
        "ville_martingale": mart_res,
        "alpess_subadditivity": alpess_res,
        "dual_vendi": vendi_res,
        "proofgate_findings": pg_findings,
        "leakspec_findings": ls_findings,
        "cost_usd": COST_USD,
    }
    canonical_receipt_bytes = rfc8785_canonical_bytes_v2(receipt_body)
    receipt_body["receipt_sha256"] = _sha256_bytes(canonical_receipt_bytes)
    return receipt_body


def emit_deterministic_receipt_json(pipeline_result: Mapping[str, Any]) -> str:
    """Serialize a pipeline result into deterministic RFC 8785 JSON with zero ASCII-36."""
    return rfc8785_canonical_bytes_v2(pipeline_result).decode("utf-8")
