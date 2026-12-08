# SPDX-License-Identifier: MIT
"""HSIC/RKHS Independence Core & Hardened LeakSpec AST Leak Gate v1.0.

Zero-dependency Pure-Python 3.10+ module implementing:
1. Biased V-statistic HSIC_b = <HKH, HLH>_F / n^2 and Song et al. (2012, JMLR Eq. 5)
   unbiased U-statistic HSIC_u with RBF median pairwise Euclidean bandwidth
   (zero-distance fallback = 1.0) and exact-bandwidth permutation testing.
2. Hardened Static AST Leakage Gate v1.0 (HSIC001, HSIC002, HSIC003) closing five
   concrete prototype v0.1 vulnerabilities:
   - Gap A (Symmetry Bypass): inspects BOTH positional arguments and all data keywords
     so hsic(y, X) cannot evade pre-split/post-split detection.
   - Gap B (DataFrame Root Collision): canonical column-path selectors distinguish
     df['target'] from df['unlabeled_aux'] and expand static feature column lists.
   - Gap C (Lexical Scope Inversion): isolates <module>, FunctionDef, and AsyncFunctionDef
     scopes and tracks split-free helper parameter forwarding at call sites.
   - Gap D (CV Pre-Loop & Unsliced Full-Data Leak - HSIC003): detects KFold,
     StratifiedKFold, GroupKFold, TimeSeriesSplit, and ShuffleSplit .split(X, y) loops
     plus 2/4/6-way train_test_split and AnnAssign unpackings.
   - Gap E (String-Literal Ignore Spoofing): enforces tokenize.COMMENT verification
     for inline '# leakspec: ignore=HSIC001|HSIC002|HSIC003|all' directives.
"""

from __future__ import annotations

import argparse
import ast
from dataclasses import asdict, dataclass
import hashlib
import io
import json
import math
from pathlib import Path
import random
import re
import statistics
import tokenize
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

SCHEMA_VERSION = "leakspec-hsic-ast-gate-v1.0"


def _vector(v: Any) -> Tuple[float, ...]:
    if isinstance(v, (list, tuple)):
        out = tuple(float(z) for z in v)
    else:
        out = (float(v),)
    if not out or not all(math.isfinite(z) for z in out):
        raise ValueError("samples must be finite, non-empty scalars/vectors")
    return out


def _vectors(samples: Sequence[Any]) -> List[Tuple[float, ...]]:
    out = [_vector(v) for v in samples]
    if not out:
        raise ValueError("empty sample")
    d = len(out[0])
    if any(len(v) != d for v in out):
        raise ValueError("inconsistent sample dimensions")
    return out


def _sqdist(a: Sequence[float], b: Sequence[float]) -> float:
    return sum((x - y) ** 2 for x, y in zip(a, b))


def median_sigma(samples: Sequence[Any]) -> float:
    """Median positive pairwise Euclidean distance; constant-vector fallback is 1.0."""
    vs = _vectors(samples)
    ds = [
        math.sqrt(_sqdist(vs[i], vs[j]))
        for i in range(len(vs))
        for j in range(i + 1, len(vs))
    ]
    positive = [d for d in ds if d > 0.0]
    return float(statistics.median(positive)) if positive else 1.0


def rbf_gram(samples: Sequence[Any], sigma: Optional[float] = None) -> List[List[float]]:
    vs = _vectors(samples)
    s = median_sigma(vs) if sigma is None else float(sigma)
    if not math.isfinite(s) or s <= 0.0:
        raise ValueError("sigma must be positive and finite")
    den = 2.0 * s * s
    n = len(vs)
    return [
        [1.0 if i == j else math.exp(-_sqdist(vs[i], vs[j]) / den) for j in range(n)]
        for i in range(n)
    ]


def center_gram(k: Sequence[Sequence[float]]) -> List[List[float]]:
    n = len(k)
    if n == 0 or any(len(row) != n for row in k):
        raise ValueError("Gram matrix must be non-empty and square")
    row = [sum(r) / n for r in k]
    col = [sum(k[i][j] for i in range(n)) / n for j in range(n)]
    grand = sum(row) / n
    return [[k[i][j] - row[i] - col[j] + grand for j in range(n)] for i in range(n)]


def _paired(x: Sequence[Any], y: Sequence[Any]) -> Tuple[int, List[Tuple[float, ...]], List[Tuple[float, ...]]]:
    if len(x) != len(y) or len(x) < 4:
        raise ValueError("paired samples need equal length n >= 4")
    return len(x), _vectors(x), _vectors(y)


def hsic_biased(x: Sequence[Any], y: Sequence[Any]) -> float:
    """Biased V-statistic HSIC_b = <HKH, HLH>_F / n**2 = tr(K H L H) / n**2."""
    n, xv, yv = _paired(x, y)
    kc = center_gram(rbf_gram(xv))
    lc = center_gram(rbf_gram(yv))
    return sum(kc[i][j] * lc[i][j] for i in range(n) for j in range(n)) / float(n * n)


def hsic_unbiased_from_grams(k_mat: Sequence[Sequence[float]], l_mat: Sequence[Sequence[float]]) -> float:
    """Song et al. (2012, JMLR Eq. 5) unbiased HSIC_u without mutating caller matrices."""
    n = len(k_mat)
    if len(l_mat) != n or n < 4:
        raise ValueError("unbiased HSIC_u requires matching square Gram matrices with n >= 4")
    kt = [[0.0 if i == j else float(k_mat[i][j]) for j in range(n)] for i in range(n)]
    lt = [[0.0 if i == j else float(l_mat[i][j]) for j in range(n)] for i in range(n)]
    tr_kl = sum(kt[i][j] * lt[j][i] for i in range(n) for j in range(n))
    col_k = [sum(kt[i][j] for i in range(n)) for j in range(n)]
    row_l = [sum(lt[j]) for j in range(n)]
    sum_k = sum(col_k)
    sum_l = sum(row_l)
    one_kl_one = sum(col_k[j] * row_l[j] for j in range(n))
    return (
        tr_kl
        + (sum_k * sum_l) / float((n - 1) * (n - 2))
        - 2.0 * one_kl_one / float(n - 2)
    ) / float(n * (n - 3))


def hsic_unbiased(x: Sequence[Any], y: Sequence[Any]) -> float:
    """Unbiased U-statistic HSIC_u (Song et al. 2012); diagonals zeroed on fresh copies, n >= 4."""
    _, xv, yv = _paired(x, y)
    return hsic_unbiased_from_grams(rbf_gram(xv), rbf_gram(yv))


def hsic_permutation_test(
    x: Sequence[Any],
    y: Sequence[Any],
    *,
    permutations: int = 199,
    seed: int = 0,
) -> Dict[str, Any]:
    """Upper-tail permutation test for HSIC_b with exact plus-one calibration (exceed + 1)/(B + 1)."""
    n, xv, yv = _paired(x, y)
    if not isinstance(permutations, int) or isinstance(permutations, bool) or permutations < 1:
        raise ValueError("permutations must be a positive integer")
    k_raw = rbf_gram(xv)
    l_raw = rbf_gram(yv)
    kc = center_gram(k_raw)
    lc = center_gram(l_raw)

    def stat(order: Optional[Sequence[int]] = None) -> float:
        if order is None:
            return sum(kc[i][j] * lc[i][j] for i in range(n) for j in range(n)) / float(n * n)
        return sum(
            kc[i][j] * lc[order[i]][order[j]] for i in range(n) for j in range(n)
        ) / float(n * n)

    observed = stat()
    rng = random.Random(seed)
    exceed = 0
    order = list(range(n))
    for _ in range(permutations):
        rng.shuffle(order)
        if stat(order) >= observed - 1e-15:
            exceed += 1
    return {
        "n": n,
        "statistic_hsic_b": observed,
        "statistic_hsic_u": hsic_unbiased_from_grams(k_raw, l_raw),
        "p_value": (exceed + 1.0) / (permutations + 1.0),
        "permutations": permutations,
        "seed": seed,
        "sigma_x": median_sigma(xv),
        "sigma_y": median_sigma(yv),
        "alternative": "upper_tail_dependence",
    }


HSIC_DATA_KEYWORDS: frozenset[str] = frozenset(
    {"x", "y", "X", "Y", "a", "b", "u", "v", "features", "feature", "target", "targets", "label", "labels", "lhs", "rhs"}
)

TARGET_LIKE_NAMES: frozenset[str] = frozenset(
    {"y", "target", "targets", "label", "labels", "y_true", "ytrue"}
)

CV_SPLITTER_CLASSES: frozenset[str] = frozenset(
    {
        "KFold",
        "StratifiedKFold",
        "GroupKFold",
        "TimeSeriesSplit",
        "RepeatedKFold",
        "RepeatedStratifiedKFold",
        "StratifiedGroupKFold",
        "ShuffleSplit",
        "StratifiedShuffleSplit",
        "LeaveOneOut",
        "LeavePOut",
        "PredefinedSplit",
    }
)

TRANSPARENT_ATTRS: frozenset[str] = frozenset({"values"})
TRANSPARENT_METHODS: frozenset[str] = frozenset(
    {"to_numpy", "ravel", "flatten", "squeeze", "copy", "tolist"}
)

_RE_IGNORE_COMMENT = re.compile(
    r"(?i)#\s*leakspec\s*:\s*ignore\s*=\s*([a-z0-9_,\s-]+)"
)

Selector = Tuple[object, ...]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    line: int
    column: int
    message: str
    scope: str = "<module>"


def _call_name(call: ast.Call, alias_map: Optional[Mapping[str, str]] = None) -> str:
    f = call.func
    if isinstance(f, ast.Name):
        return alias_map.get(f.id, f.id) if alias_map else f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return ""


def _is_hsic_name(name: str) -> bool:
    return "hsic" in name.casefold()


def _unwrap_transparent(node: ast.AST) -> ast.AST:
    cur = node
    while True:
        if (
            isinstance(cur, ast.Call)
            and isinstance(cur.func, ast.Attribute)
            and cur.func.attr in TRANSPARENT_METHODS
            and not cur.args
            and not cur.keywords
        ):
            cur = cur.func.value
            continue
        if isinstance(cur, ast.Attribute) and cur.attr in TRANSPARENT_ATTRS:
            cur = cur.value
            continue
        break
    return cur


def _canonical_selector(node: ast.AST) -> Optional[Selector]:
    node = _unwrap_transparent(node)
    if isinstance(node, ast.Name):
        return ("name", node.id)
    if isinstance(node, ast.Attribute):
        if node.attr not in {"iloc", "loc"}:
            base = _canonical_selector(node.value)
            if base is not None:
                return base + (("col", node.attr),)
        return None
    if isinstance(node, ast.Subscript):
        if isinstance(node.value, ast.Attribute) and node.value.attr in {"loc", "iloc"}:
            base = _canonical_selector(node.value.value)
            if base is None:
                return None
            sl = node.slice
            if isinstance(sl, ast.Tuple) and len(sl.elts) == 2:
                row_sl, col_sl = sl.elts
                if isinstance(row_sl, ast.Slice) and row_sl.lower is None and row_sl.upper is None:
                    if isinstance(col_sl, ast.Constant) and isinstance(col_sl.value, str):
                        return base + (("col", col_sl.value),)
                    return base + (("sub_expr", ast.dump(col_sl, include_attributes=False)),)
                return base + (("row_indexed", ast.dump(row_sl, include_attributes=False)),)
            return base + (("row_indexed", ast.dump(sl, include_attributes=False)),)
        base = _canonical_selector(node.value)
        if base is None:
            return None
        sl = node.slice
        if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
            return base + (("col", sl.value),)
        if isinstance(sl, ast.Tuple) and len(sl.elts) == 2:
            row_sl, col_sl = sl.elts
            if isinstance(row_sl, ast.Slice) and row_sl.lower is None and row_sl.upper is None:
                if isinstance(col_sl, ast.Constant) and isinstance(col_sl.value, str):
                    return base + (("col", col_sl.value),)
                return base + (("sub_expr", ast.dump(col_sl, include_attributes=False)),)
            return base + (("row_indexed", ast.dump(row_sl, include_attributes=False)),)
        return base + (("sub_expr", ast.dump(sl, include_attributes=False)),)
    return None


def _selector_root_name(sel: Optional[Selector]) -> Optional[str]:
    if sel is not None and len(sel) >= 2 and sel[0] == "name" and isinstance(sel[1], str):
        return sel[1]
    return None


def _target_like_node(node: ast.AST) -> bool:
    sel = _canonical_selector(node)
    if sel is None:
        return False
    if len(sel) == 2 and sel[0] == "name":
        return str(sel[1]).casefold().lstrip("_") in TARGET_LIKE_NAMES
    last = sel[-1]
    if isinstance(last, tuple) and len(last) == 2 and last[0] == "col":
        return str(last[1]).casefold().lstrip("_") in TARGET_LIKE_NAMES
    return False


def _selector_matches_full(arg_sel: Optional[Selector], full_selectors: Set[Selector]) -> bool:
    if arg_sel is None:
        return False
    if arg_sel in full_selectors:
        return True
    if len(arg_sel) > 2 and any(isinstance(part, tuple) and part[0] == "row_indexed" for part in arg_sel[2:]):
        return False
    if len(arg_sel) > 2 and arg_sel[:2] in full_selectors:
        return True
    return False


def _is_fold_indexed(node: ast.AST, fold_vars: Set[str]) -> bool:
    if not fold_vars:
        return False
    node = _unwrap_transparent(node)
    if isinstance(node, ast.Subscript):
        sl = node.slice
        row_part = sl.elts[0] if isinstance(sl, ast.Tuple) and sl.elts else sl
        for sub in ast.walk(row_part):
            if isinstance(sub, ast.Name) and sub.id in fold_vars:
                return True
        return _is_fold_indexed(node.value, fold_vars)
    if isinstance(node, ast.Attribute):
        return _is_fold_indexed(node.value, fold_vars)
    return False


def _extract_hsic_data_args(call: ast.Call) -> List[ast.AST]:
    out: List[ast.AST] = list(call.args[:2])
    for kw in call.keywords:
        if kw.arg in HSIC_DATA_KEYWORDS:
            out.append(kw.value)
    return out


def _extract_comment_suppressions(source: str) -> Dict[int, Set[str]]:
    suppressed: Dict[int, Set[str]] = {}
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type != tokenize.COMMENT:
                continue
            m = _RE_IGNORE_COMMENT.search(tok.string)
            if not m:
                continue
            rules = {part.strip().upper() for part in m.group(1).split(",") if part.strip()}
            suppressed.setdefault(tok.start[0], set()).update(rules)
    except (tokenize.TokenError, IndentationError):
        pass
    return suppressed


def _iter_scope_nodes_no_nested_defs(body: Sequence[ast.stmt]) -> Iterable[ast.AST]:
    stack: List[ast.AST] = [
        st for st in reversed(body) if not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    ]
    while stack:
        cur = stack.pop()
        yield cur
        for child in reversed(list(ast.iter_child_nodes(cur))):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            stack.append(child)


def _collect_aliases(body: Sequence[ast.stmt], parent_aliases: Mapping[str, str]) -> Dict[str, str]:
    aliases = dict(parent_aliases)
    for node in _iter_scope_nodes_no_nested_defs(body):
        if isinstance(node, ast.ImportFrom):
            for al in node.names:
                if al.name != "*":
                    aliases[al.asname or al.name] = al.name
    return aliases


def _collect_const_col_lists(body: Sequence[ast.stmt]) -> Dict[str, List[str]]:
    cols: Dict[str, List[str]] = {}
    for node in _iter_scope_nodes_no_nested_defs(body):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, (ast.List, ast.Tuple)):
                vals = [e.value for e in node.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
                if vals and len(vals) == len(node.value.elts):
                    cols[node.targets[0].id] = vals
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            if isinstance(node.value, (ast.List, ast.Tuple)):
                vals = [e.value for e in node.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
                if vals and len(vals) == len(node.value.elts):
                    cols[node.target.id] = vals
    return cols


def _expand_input_selectors(arg: ast.AST, col_lists: Mapping[str, List[str]]) -> Set[Selector]:
    out: Set[Selector] = set()
    sel = _canonical_selector(arg)
    if sel is not None:
        out.add(sel)
    unwrapped = _unwrap_transparent(arg)
    if isinstance(unwrapped, ast.Subscript):
        base = _canonical_selector(unwrapped.value)
        if base is not None:
            sl = unwrapped.slice
            if isinstance(sl, ast.Name) and sl.id in col_lists:
                for c in col_lists[sl.id]:
                    out.add(base + (("col", c),))
            elif isinstance(sl, (ast.List, ast.Tuple)):
                for elt in sl.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        out.add(base + (("col", elt.value),))
    return out


def _extract_assigned_names(target: ast.AST) -> List[str]:
    return [n.id for n in ast.walk(target) if isinstance(n, ast.Name)]


def _unwrap_cv_split_call(
    iter_node: ast.AST,
    splitter_vars: Set[str],
    aliases: Mapping[str, str],
) -> Optional[ast.Call]:
    cur = iter_node
    while (
        isinstance(cur, ast.Call)
        and isinstance(cur.func, ast.Name)
        and cur.func.id in {"enumerate", "list", "tuple"}
        and cur.args
    ):
        cur = cur.args[0]
    if isinstance(cur, ast.Call) and isinstance(cur.func, ast.Attribute) and cur.func.attr == "split":
        recv = cur.func.value
        if isinstance(recv, ast.Call) and _call_name(recv, aliases) in CV_SPLITTER_CLASSES:
            return cur
        if isinstance(recv, ast.Name) and recv.id in splitter_vars:
            return cur
    return None


def _summarize_helper_hsic_params(
    fn_node: Union[ast.FunctionDef, ast.AsyncFunctionDef],
    aliases: Mapping[str, str],
) -> Tuple[Set[int], Set[str]]:
    params = [a.arg for a in fn_node.args.args]
    if not params:
        return set(), set()
    p_idx = {nm: idx for idx, nm in enumerate(params)}
    local_aliases = _collect_aliases(fn_node.body, aliases)

    splitter_vars: Set[str] = set()
    for node in _iter_scope_nodes_no_nested_defs(fn_node.body):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            if _call_name(node.value, local_aliases) in CV_SPLITTER_CLASSES:
                for t in node.targets:
                    splitter_vars.update(_extract_assigned_names(t))
        if isinstance(node, ast.Call) and _call_name(node, local_aliases) == "train_test_split":
            return set(), set()
        if isinstance(node, (ast.For, ast.AsyncFor)) and _unwrap_cv_split_call(node.iter, splitter_vars, local_aliases):
            return set(), set()

    idxs: Set[int] = set()
    names: Set[str] = set()
    for node in _iter_scope_nodes_no_nested_defs(fn_node.body):
        if isinstance(node, ast.Call) and _is_hsic_name(_call_name(node, local_aliases)):
            for arg in _extract_hsic_data_args(node):
                sel = _canonical_selector(arg)
                root = _selector_root_name(sel)
                if root in p_idx:
                    idxs.add(p_idx[root])
                    names.add(root)
    return idxs, names


@dataclass
class _ScopeSplitSummary:
    holdout_lines: List[int]
    full_selectors: Set[Selector]
    partition_vars: Set[str]
    cv_loops: List[Tuple[int, int, Set[Selector], Set[str]]]


def _collect_scope_splits(
    body: Sequence[ast.stmt],
    aliases: Mapping[str, str],
    col_lists: Mapping[str, List[str]],
) -> _ScopeSplitSummary:
    holdout_lines: List[int] = []
    full_selectors: Set[Selector] = set()
    partition_vars: Set[str] = set()
    splitter_vars: Set[str] = set()
    cv_loops: List[Tuple[int, int, Set[Selector], Set[str]]] = []

    for node in _iter_scope_nodes_no_nested_defs(body):
        val_call: Optional[ast.Call] = None
        targets: List[ast.AST] = []
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            val_call = node.value
            targets = list(node.targets)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.value, ast.Call):
            val_call = node.value
            targets = [node.target]

        if val_call is not None:
            cname = _call_name(val_call, aliases)
            if cname in CV_SPLITTER_CLASSES:
                for t in targets:
                    splitter_vars.update(_extract_assigned_names(t))
            elif cname == "train_test_split" and val_call.args:
                holdout_lines.append(int(getattr(node, "lineno", 1)))
                for arg in val_call.args:
                    full_selectors.update(_expand_input_selectors(arg, col_lists))
                for kw in val_call.keywords:
                    if kw.arg in {"arrays"}:
                        full_selectors.update(_expand_input_selectors(kw.value, col_lists))
                for t in targets:
                    partition_vars.update(_extract_assigned_names(t))

        if isinstance(node, (ast.For, ast.AsyncFor)):
            cv_call = _unwrap_cv_split_call(node.iter, splitter_vars, aliases)
            if cv_call is not None:
                cv_sels: Set[Selector] = set()
                for arg in cv_call.args:
                    cv_sels.update(_expand_input_selectors(arg, col_lists))
                for kw in cv_call.keywords:
                    if kw.arg in {"X", "y", "groups"}:
                        cv_sels.update(_expand_input_selectors(kw.value, col_lists))
                f_vars = set(_extract_assigned_names(node.target))
                start_ln = int(getattr(node, "lineno", 1))
                end_ln = int(getattr(node, "end_lineno", start_ln))
                cv_loops.append((start_ln, end_ln, cv_sels, f_vars))

    holdout_lines.sort()
    return _ScopeSplitSummary(
        holdout_lines=holdout_lines,
        full_selectors=full_selectors,
        partition_vars=partition_vars,
        cv_loops=cv_loops,
    )


def _scan_single_scope(
    scope_name: str,
    body: Sequence[ast.stmt],
    parent_aliases: Mapping[str, str],
    helper_map: Mapping[str, Tuple[Set[int], Set[str]]],
) -> Tuple[List[Finding], int, List[int]]:
    aliases = _collect_aliases(body, parent_aliases)
    col_lists = _collect_const_col_lists(body)

    local_helpers = dict(helper_map)
    for st in body:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            idxs, pnames = _summarize_helper_hsic_params(st, aliases)
            if idxs or pnames:
                local_helpers[st.name] = (idxs, pnames)
            else:
                local_helpers.pop(st.name, None)

    splits = _collect_scope_splits(body, aliases, col_lists)
    first_holdout = splits.holdout_lines[0] if splits.holdout_lines else None
    all_cv_selectors: Set[Selector] = set()
    for _, _, csels, _ in splits.cv_loops:
        all_cv_selectors.update(csels)
    first_cv_line = min((ln for ln, _, _, _ in splits.cv_loops), default=None)

    findings: List[Finding] = []
    hsic_calls = 0

    calls = sorted(
        (n for n in _iter_scope_nodes_no_nested_defs(body) if isinstance(n, ast.Call)),
        key=lambda n: (int(getattr(n, "lineno", 0)), int(getattr(n, "col_offset", 0))),
    )

    for call in calls:
        cname = _call_name(call, aliases)
        direct_hsic = _is_hsic_name(cname)
        helper_spec = None if direct_hsic else local_helpers.get(cname)
        if not direct_hsic and helper_spec is None:
            continue

        if direct_hsic:
            hsic_calls += 1
            arg_nodes = _extract_hsic_data_args(call)
        else:
            idxs, pnames = helper_spec  # type: ignore[misc]
            arg_nodes = [call.args[i] for i in sorted(idxs) if i < len(call.args)]
            for kw in call.keywords:
                if kw.arg in pnames:
                    arg_nodes.append(kw.value)

        if not arg_nodes:
            continue

        lineno = int(getattr(call, "lineno", 1))
        col = int(getattr(call, "col_offset", 0)) + 1

        active_fold_vars: Set[str] = set()
        enclosing_cv_sels: Set[Selector] = set()
        in_cv_loop = False
        for cv_start, cv_end, cv_sels, f_vars in splits.cv_loops:
            if cv_start < lineno <= cv_end:
                in_cv_loop = True
                active_fold_vars.update(f_vars)
                enclosing_cv_sels.update(cv_sels)

        rule_id: Optional[str] = None
        msg = ""

        if first_holdout is not None and lineno < first_holdout:
            if any(
                _selector_matches_full(_canonical_selector(a), splits.full_selectors)
                or _target_like_node(a)
                for a in arg_nodes
            ):
                rule_id = "HSIC001"
                msg = (
                    "target-aware or full-dataset HSIC precedes train_test_split; "
                    "compute selection strictly on training split"
                )
        elif first_holdout is not None and lineno >= first_holdout:
            for a in arg_nodes:
                sel = _canonical_selector(a)
                root = _selector_root_name(sel)
                if root in splits.partition_vars and sel == ("name", root):
                    continue
                if _is_fold_indexed(a, active_fold_vars):
                    continue
                if _selector_matches_full(sel, splits.full_selectors):
                    rule_id = "HSIC002"
                    msg = (
                        "HSIC accesses pre-split full dataset/target after train_test_split; "
                        "use X_train/y_train instead"
                    )
                    break

        if rule_id is None and splits.cv_loops:
            if first_cv_line is not None and lineno <= first_cv_line and not in_cv_loop:
                if any(
                    _selector_matches_full(_canonical_selector(a), all_cv_selectors)
                    or _target_like_node(a)
                    for a in arg_nodes
                ):
                    rule_id = "HSIC003"
                    msg = (
                        "HSIC computed on full cross-validation dataset before CV .split() loop; "
                        "move inside fold loop and slice with fold train indices"
                    )
            elif in_cv_loop:
                for a in arg_nodes:
                    sel = _canonical_selector(a)
                    if _is_fold_indexed(a, active_fold_vars):
                        continue
                    if _selector_matches_full(sel, enclosing_cv_sels):
                        rule_id = "HSIC003"
                        msg = (
                            "HSIC inside CV .split() loop uses unsliced full dataset/target; "
                            "index with fold train indices (e.g. X[tr], y[tr])"
                        )
                        break

        if rule_id is not None:
            findings.append(Finding(rule_id, "error", lineno, col, msg, scope_name))

    all_split_lines = sorted(set(splits.holdout_lines + [ln for ln, _, _, _ in splits.cv_loops]))

    for st in body:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            sub_f, sub_c, sub_s = _scan_single_scope(
                f"{scope_name}.{st.name}" if scope_name != "<module>" else st.name,
                st.body,
                aliases,
                local_helpers,
            )
            findings.extend(sub_f)
            hsic_calls += sub_c
            all_split_lines.extend(sub_s)
        elif isinstance(st, ast.ClassDef):
            for item in st.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    sub_f, sub_c, sub_s = _scan_single_scope(
                        f"{st.name}.{item.name}",
                        item.body,
                        aliases,
                        local_helpers,
                    )
                    findings.extend(sub_f)
                    hsic_calls += sub_c
                    all_split_lines.extend(sub_s)

    return findings, hsic_calls, sorted(set(all_split_lines))


def scan_source(source: str, path: str = "<memory>") -> Dict[str, Any]:
    """Static AST scan of Python source without importing or executing it."""
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as exc:
        return {
            "schema_version": SCHEMA_VERSION,
            "path": path,
            "verdict": "HSIC_SCAN_ERROR",
            "findings": [],
            "findings_count": 0,
            "hsic_calls": 0,
            "split_lines": [],
            "suppressed_lines_count": 0,
            "syntax_error": {"line": exc.lineno, "message": exc.msg},
        }

    comment_ignores = _extract_comment_suppressions(source)
    raw_findings, hsic_calls, split_lines = _scan_single_scope("<module>", tree.body, {}, {})

    kept: List[Finding] = []
    suppressed_lines: Set[int] = set()
    for f in raw_findings:
        ign = comment_ignores.get(f.line, set())
        if "ALL" in ign or f.rule_id.upper() in ign:
            suppressed_lines.add(f.line)
            continue
        kept.append(f)

    kept.sort(key=lambda item: (item.line, item.column, item.rule_id))
    report: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "path": path,
        "verdict": "HSIC_LEAK" if kept else "HSIC_CLEAN",
        "findings": [asdict(f) for f in kept],
        "findings_count": len(kept),
        "hsic_calls": hsic_calls,
        "split_lines": split_lines,
        "suppressed_lines_count": len(suppressed_lines),
    }
    canon = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    report["receipt_sha256"] = hashlib.sha256(canon).hexdigest()
    return report


def run_self_tests() -> Dict[str, Any]:
    rng = random.Random(20261202)
    n = 48
    x = [rng.uniform(-2.0, 2.0) for _ in range(n)]
    y_nonlinear = [v * v + 0.05 * rng.gauss(0.0, 1.0) for v in x]
    y_independent = [rng.gauss(0.0, 1.0) for _ in range(n)]

    nonlinear = hsic_permutation_test(x, y_nonlinear, permutations=199, seed=7)
    independent = hsic_permutation_test(x, y_independent, permutations=199, seed=8)

    assert abs(hsic_biased(x, y_nonlinear) - hsic_biased(y_nonlinear, x)) < 1e-15
    assert abs(hsic_unbiased(x, y_nonlinear) - hsic_unbiased(y_nonlinear, x)) < 1e-15

    x4 = [-1.2, -0.3, 0.7, 1.9]
    y4 = [v * v for v in x4]
    k4 = rbf_gram(x4)
    l4 = rbf_gram(y4)
    quad_sum = 0.0
    for i in range(4):
        for j in range(4):
            if j == i:
                continue
            for q in range(4):
                if q in (i, j):
                    continue
                for r in range(4):
                    if r in (i, j, q):
                        continue
                    quad_sum += k4[i][j] * (l4[i][j] + l4[q][r] - 2.0 * l4[i][q])
    u4_exact = quad_sum / 24.0
    assert abs(hsic_unbiased(x4, y4) - u4_exact) < 1e-15

    r_sym = scan_source(
        "from sklearn.model_selection import train_test_split\n"
        "s = hsic(y, X)\n"
        "X_tr, X_te, y_tr, y_te = train_test_split(X, y)\n"
    )
    assert r_sym["verdict"] == "HSIC_LEAK" and r_sym["findings"][0]["rule_id"] == "HSIC001"

    r_df = scan_source(
        "from sklearn.model_selection import train_test_split\n"
        "feats = ['f1', 'f2']\n"
        "X_tr, X_te, y_tr, y_te = train_test_split(df[feats], df['target'])\n"
        "ok = hsic(X_tr, df['unlabeled_aux'])\n"
    )
    assert r_df["verdict"] == "HSIC_CLEAN"

    r_scope = scan_source(
        "from sklearn.model_selection import train_test_split\n"
        "def eval_fold(X_f, y):\n"
        "    return hsic(X_f, y)\n"
        "def main(X, y):\n"
        "    X_tr, X_te, y_tr, y_te = train_test_split(X, y)\n"
        "    return eval_fold(X_tr, y_tr)\n"
    )
    assert r_scope["verdict"] == "HSIC_CLEAN"

    r_cv = scan_source(
        "from sklearn.model_selection import StratifiedKFold\n"
        "leak = hsic(X, y)\n"
        "for tr, va in StratifiedKFold(n_splits=5).split(X, y):\n"
        "    ok = hsic(X[tr], y[tr])\n"
    )
    assert [f["rule_id"] for f in r_cv["findings"]] == ["HSIC003"]

    r_spoof = scan_source(
        "from sklearn.model_selection import train_test_split\n"
        "scores = hsic(X, y); tag = '# leakspec: ignore=HSIC001'\n"
        "X_tr, X_te, y_tr, y_te = train_test_split(X, y)\n"
    )
    assert r_spoof["verdict"] == "HSIC_LEAK" and r_spoof["suppressed_lines_count"] == 0

    return {
        "schema_version": SCHEMA_VERSION,
        "nonlinear": nonlinear,
        "independent": independent,
        "u4_exact_diff": abs(hsic_unbiased(x4, y4) - u4_exact),
        "assertions": "ALL_PASSED",
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scan", type=Path, help="Python file to scan statically")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        print(json.dumps(run_self_tests(), indent=2, sort_keys=True))
        return 0
    if args.scan:
        rep = scan_source(args.scan.read_text(encoding="utf-8"), str(args.scan))
        print(json.dumps(rep, indent=2, sort_keys=True))
        return 2 if rep["verdict"] == "HSIC_LEAK" else (1 if rep["verdict"] == "HSIC_SCAN_ERROR" else 0)
    ap.error("choose --scan PATH or --self-test")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
