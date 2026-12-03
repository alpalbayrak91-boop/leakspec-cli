# SPDX-License-Identifier: MIT
"""
Zero-dependency Static Python AST Lookahead & Data-Leakage Guard for LeakSpec CLI (v3.2.1).

Analyzes Python source files or directories using the standard library `ast`
and `tokenize` modules to detect deterministic temporal lookahead and pre-split
leakage patterns (LS-AST-001..006), with in-scope constant propagation and
arithmetic folding, **kwargs dictionary unpacking, dynamic getattr() resolution,
import-alias resolution, inline pre-split fit detection inside train_test_split,
positional fillna(None, 'bfill') detection, tokenize-verified comment-anchored
inline ignore suppression, glob exclusions, severity filtering, canonical
SHA-256 receipts, and OASIS SARIF v2.1.0 export.
"""

from __future__ import annotations

import ast
import fnmatch
import hashlib
import io
import json
import os
import re
import tokenize
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple

REPO_URI = "https://github.com/alpalbayrak91-boop/leakspec-cli"
SARIF_SCHEMA_URI = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json"
)

SEVERITY_RANK: Mapping[str, int] = {"warning": 1, "error": 2}
_RE_INLINE_IGNORE = re.compile(r"(?i)#\s*leakspec" + r":ignore\b")
_UNRESOLVED = object()

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".venv",
        "venv",
        "node_modules",
        "build",
        "dist",
    }
)

PREPROCESSOR_CLASSES = frozenset(
    {
        "StandardScaler",
        "MinMaxScaler",
        "RobustScaler",
        "MaxAbsScaler",
        "QuantileTransformer",
        "PowerTransformer",
        "Normalizer",
        "SimpleImputer",
        "IterativeImputer",
        "KNNImputer",
        "OneHotEncoder",
        "OrdinalEncoder",
        "TargetEncoder",
        "LabelEncoder",
        "TfidfVectorizer",
        "CountVectorizer",
        "HashingVectorizer",
        "PCA",
        "TruncatedSVD",
        "SelectKBest",
        "SelectPercentile",
        "KBinsDiscretizer",
        "Pipeline",
        "make_pipeline",
        "ColumnTransformer",
        "make_column_transformer",
        "FeatureUnion",
        "make_union",
        "FunctionTransformer",
    }
)

AST_LEAK_RULES: Tuple[Dict[str, str], ...] = (
    {
        "id": "LS-AST-001",
        "name": "Negative Shift Lookahead",
        "severity": "error",
        "description": "Detected .shift() call with a negative period constant peeking into future rows",
    },
    {
        "id": "LS-AST-002",
        "name": "Centered Rolling Window Lookahead",
        "severity": "error",
        "description": "Detected .rolling(..., center=True) window using future observations",
    },
    {
        "id": "LS-AST-003",
        "name": "Backward Fill Future Propagation",
        "severity": "error",
        "description": "Detected backward-fill or backward interpolation propagating future values into the past",
    },
    {
        "id": "LS-AST-004",
        "name": "Pre-Split Global Fit/Fit-Transform Leakage",
        "severity": "error",
        "description": "Detected preprocessor .fit() or .fit_transform() called on dataset before train_test_split()",
    },
    {
        "id": "LS-AST-005",
        "name": "Negative-Period Future Differencing",
        "severity": "warning",
        "description": "Detected .diff() or .pct_change() call with a negative period constant",
    },
    {
        "id": "LS-AST-006",
        "name": "Forward/Nearest As-Of Merge Lookahead",
        "severity": "error",
        "description": "Detected merge_asof(..., direction='forward'|'nearest') matching future timestamps",
    },
)

_RULE_MAP: Mapping[str, Dict[str, str]] = {r["id"]: r for r in AST_LEAK_RULES}


def _is_real_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_real_number(val: object) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _eval_const(node: ast.AST, env: Optional[Mapping[str, object]] = None) -> object:
    """Evaluate constant literals, scoped bindings, arithmetic/boolean folding, and constant dicts."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (int, float, bool, str, type(None))):
            return node.value
        return _UNRESOLVED

    if isinstance(node, ast.Name):
        if env is not None and node.id in env:
            return env[node.id]
        return _UNRESOLVED

    if isinstance(node, ast.UnaryOp):
        inner = _eval_const(node.operand, env)
        if inner is _UNRESOLVED:
            return _UNRESOLVED
        if isinstance(node.op, ast.USub) and _is_real_number(inner):
            return -inner  # type: ignore[operator]
        if isinstance(node.op, ast.UAdd) and _is_real_number(inner):
            return +inner  # type: ignore[operator]
        if isinstance(node.op, ast.Not) and isinstance(inner, bool):
            return not inner
        if isinstance(node.op, ast.Invert) and _is_real_int(inner):
            return ~inner  # type: ignore[operator]
        return _UNRESOLVED

    if isinstance(node, ast.BinOp):
        left = _eval_const(node.left, env)
        right = _eval_const(node.right, env)
        if left is _UNRESOLVED or right is _UNRESOLVED:
            return _UNRESOLVED
        if isinstance(left, str) and isinstance(right, str) and isinstance(node.op, ast.Add):
            if len(left) + len(right) <= 256:
                return left + right
            return _UNRESOLVED
        if _is_real_number(left) and _is_real_number(right):
            if isinstance(node.op, ast.Add):
                return left + right  # type: ignore[operator]
            if isinstance(node.op, ast.Sub):
                return left - right  # type: ignore[operator]
            if isinstance(node.op, ast.Mult):
                return left * right  # type: ignore[operator]
            if isinstance(node.op, ast.FloorDiv) and right != 0:
                return left // right  # type: ignore[operator]
            if isinstance(node.op, ast.Div) and right != 0:
                res = left / right  # type: ignore[operator]
                if isinstance(res, float) and res.is_integer():
                    return int(res)
                return res
            if isinstance(node.op, ast.Mod) and right != 0:
                return left % right  # type: ignore[operator]
            if (
                isinstance(node.op, ast.Pow)
                and _is_real_int(right)
                and 0 <= right <= 16  # type: ignore[operator]
                and abs(left) <= 1000  # type: ignore[arg-type]
            ):
                return left ** right  # type: ignore[operator]
        return _UNRESOLVED

    if isinstance(node, ast.BoolOp):
        vals = [_eval_const(v, env) for v in node.values]
        if all(isinstance(v, bool) for v in vals):
            if isinstance(node.op, ast.And):
                return all(vals)
            if isinstance(node.op, ast.Or):
                return any(vals)
        return _UNRESOLVED

    if isinstance(node, ast.Dict):
        out: Dict[str, object] = {}
        for k_node, v_node in zip(node.keys, node.values):
            if k_node is None:
                sub = _const_dict(v_node, env)
                if sub is not None:
                    out.update(sub)
            else:
                k_val = _eval_const(k_node, env)
                if isinstance(k_val, str):
                    v_val = _eval_const(v_node, env)
                    if v_val is not _UNRESOLVED:
                        out[k_val] = v_val
        return out

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict":
        out_d: Dict[str, object] = {}
        if len(node.args) == 1:
            base = _const_dict(node.args[0], env)
            if base is not None:
                out_d.update(base)
        elif len(node.args) > 1:
            return _UNRESOLVED
        for kw in node.keywords:
            if kw.arg is None:
                sub = _const_dict(kw.value, env)
                if sub is not None:
                    out_d.update(sub)
            else:
                v_val = _eval_const(kw.value, env)
                if v_val is not _UNRESOLVED:
                    out_d[kw.arg] = v_val
        return out_d

    if isinstance(node, ast.Subscript):
        base_val = _eval_const(node.value, env)
        key_val = _eval_const(node.slice, env)
        if isinstance(base_val, dict) and isinstance(key_val, str) and key_val in base_val:
            return base_val[key_val]
        return _UNRESOLVED

    return _UNRESOLVED


def _const_int(node: ast.AST, env: Optional[Mapping[str, object]] = None) -> Optional[int]:
    val = _eval_const(node, env)
    if _is_real_int(val):
        return int(val)  # type: ignore[arg-type]
    return None


def _const_bool(node: ast.AST, env: Optional[Mapping[str, object]] = None) -> Optional[bool]:
    val = _eval_const(node, env)
    if isinstance(val, bool):
        return val
    return None


def _const_str(node: ast.AST, env: Optional[Mapping[str, object]] = None) -> Optional[str]:
    val = _eval_const(node, env)
    if isinstance(val, str):
        return val
    return None


def _const_dict(node: ast.AST, env: Optional[Mapping[str, object]] = None) -> Optional[Dict[str, object]]:
    val = _eval_const(node, env)
    if isinstance(val, dict):
        return val
    return None


def _resolve_call_kwargs(call: ast.Call, env: Optional[Mapping[str, object]] = None) -> Dict[str, object]:
    """Resolve explicit keyword arguments and **kwargs unpacked dicts in call order."""
    resolved: Dict[str, object] = {}
    for kw in call.keywords:
        if kw.arg is None:
            unpacked = _const_dict(kw.value, env)
            if unpacked is not None:
                resolved.update(unpacked)
        else:
            val = _eval_const(kw.value, env)
            if val is not _UNRESOLVED:
                resolved[kw.arg] = val
            else:
                resolved.pop(kw.arg, None)
    return resolved


def _collect_import_aliases_in_stmts(
    stmts: Sequence[ast.stmt],
    base_aliases: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """Collect ImportFrom local aliases (e.g. SS -> StandardScaler, tts -> train_test_split) in scope."""
    alias_map: Dict[str, str] = dict(base_aliases) if base_aliases else {}
    for st in stmts:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(st, ast.ImportFrom):
            for al in st.names:
                if al.name == "*":
                    continue
                local = al.asname or al.name
                alias_map[local] = al.name
        for child_attr in ("body", "orelse", "finalbody"):
            sub = getattr(st, child_attr, None)
            if isinstance(sub, list):
                alias_map.update(_collect_import_aliases_in_stmts(sub, alias_map))
        if isinstance(st, ast.Try):
            for h in st.handlers:
                alias_map.update(_collect_import_aliases_in_stmts(h.body, alias_map))
    return alias_map


def _call_name(func: ast.AST, alias_map: Optional[Mapping[str, str]] = None) -> Optional[str]:
    if isinstance(func, ast.Name):
        if alias_map is not None:
            return alias_map.get(func.id, func.id)
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _resolve_getattr_call(
    node: ast.AST,
    env: Optional[Mapping[str, object]] = None,
) -> Optional[Tuple[ast.AST, str]]:
    """If node is getattr(obj, 'attr'), return (obj, 'attr')."""
    if not isinstance(node, ast.Call):
        return None
    if _call_name(node.func) != "getattr":
        return None
    if len(node.args) < 2:
        return None
    attr = _const_str(node.args[1], env)
    if attr is None:
        return None
    return (node.args[0], attr)


def _resolve_target_method(
    func: ast.AST,
    env: Optional[Mapping[str, object]] = None,
    bound_methods: Optional[Mapping[str, Tuple[ast.AST, str]]] = None,
    alias_map: Optional[Mapping[str, str]] = None,
) -> Optional[Tuple[Optional[ast.AST], str]]:
    """Resolve (receiver_or_None, method_or_func_name) for .attr, getattr(obj, 'attr'), or aliased names."""
    if isinstance(func, ast.Attribute):
        return (func.value, func.attr)
    ga = _resolve_getattr_call(func, env)
    if ga is not None:
        return ga
    if isinstance(func, ast.Name):
        if bound_methods is not None and func.id in bound_methods:
            return bound_methods[func.id]
        resolved_name = alias_map.get(func.id, func.id) if alias_map is not None else func.id
        return (None, resolved_name)
    return None


def _root_var_name(node: ast.AST) -> Optional[str]:
    cur = node
    while isinstance(cur, (ast.Attribute, ast.Subscript)):
        cur = cur.value
    if isinstance(cur, ast.Name):
        return cur.id
    return None


def _extract_assigned_names(targets: Sequence[ast.AST]) -> List[str]:
    names: List[str] = []
    for t in targets:
        if isinstance(t, ast.Name):
            names.append(t.id)
        elif isinstance(t, (ast.Tuple, ast.List)):
            names.extend(_extract_assigned_names(t.elts))
        elif isinstance(t, ast.Starred):
            names.extend(_extract_assigned_names([t.value]))
    return names


def _extract_func_arg_names(args: ast.arguments) -> Set[str]:
    names: Set[str] = set()
    for a in (*args.posonlyargs, *args.args, *args.kwonlyargs):
        names.add(a.arg)
    if args.vararg is not None:
        names.add(args.vararg.arg)
    if args.kwarg is not None:
        names.add(args.kwarg.arg)
    return names


def _collect_call_arg_roots(call: ast.Call) -> Set[str]:
    roots: Set[str] = set()
    for a in call.args:
        r = _root_var_name(a)
        if r:
            roots.add(r)
    for kw in call.keywords:
        if kw.arg is None and isinstance(kw.value, ast.Dict):
            for v in kw.value.values:
                r = _root_var_name(v)
                if r:
                    roots.add(r)
        else:
            r = _root_var_name(kw.value)
            if r:
                roots.add(r)
    return roots


def _extract_fit_x_arg(call: ast.Call) -> Optional[ast.AST]:
    """Extract the dataset argument X from .fit(X) / .fit(X=...) / .fit(**{'X': X})."""
    if call.args:
        return call.args[0]
    for kw in call.keywords:
        if kw.arg == "X":
            return kw.value
        if kw.arg is None and isinstance(kw.value, ast.Dict):
            for k_node, v_node in zip(kw.value.keys, kw.value.values):
                if k_node is not None and _const_str(k_node) == "X":
                    return v_node
    return None


def _is_preprocessor_call(
    node: ast.AST,
    alias_map: Optional[Mapping[str, str]] = None,
) -> bool:
    if not isinstance(node, ast.Call):
        return False
    cname = _call_name(node.func, alias_map)
    return cname in PREPROCESSOR_CLASSES


def _is_preprocessor_expr(
    node: ast.AST,
    preproc_vars: Set[str],
    alias_map: Optional[Mapping[str, str]] = None,
) -> bool:
    if isinstance(node, ast.Name) and node.id in preproc_vars:
        return True
    if _is_preprocessor_call(node, alias_map):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr in ("fit", "set_output", "set_params"):
            return _is_preprocessor_expr(node.func.value, preproc_vars, alias_map)
    return False


def _extract_ignored_lines(source: str) -> Set[int]:
    """Return 1-based line numbers containing a genuine tokenize.COMMENT inline ignore directive."""
    ignored: Set[int] = set()
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT and _RE_INLINE_IGNORE.search(tok.string):
                ignored.add(tok.start[0])
    except (tokenize.TokenError, IndentationError):
        pass
    return ignored


def _scan_scope_presplit(
    stmts: Sequence[ast.stmt],
    const_env: Optional[Mapping[str, object]] = None,
    alias_map: Optional[Mapping[str, str]] = None,
) -> List[Tuple[int, int, str]]:
    """Intra-procedural scan for preprocessor fit/fit_transform preceding or nested inside train_test_split."""
    local_aliases: Dict[str, str] = _collect_import_aliases_in_stmts(stmts, alias_map)
    preproc_vars: Set[str] = set()
    fitted_sources: Dict[str, List[Tuple[int, int, str]]] = {}
    hits: List[Tuple[int, int, str]] = []
    reported_locs: Set[Tuple[int, int]] = set()

    def _record_fit_call(call: ast.Call, assigned_to: Sequence[str]) -> None:
        resolved = _resolve_target_method(call.func, const_env, None, local_aliases)
        if resolved is None:
            return
        receiver, method = resolved
        if receiver is None or method not in ("fit", "fit_transform"):
            return
        if not _is_preprocessor_expr(receiver, preproc_vars, local_aliases):
            return
        x_arg = _extract_fit_x_arg(call)
        if x_arg is None:
            return
        src_root = _root_var_name(x_arg)
        if not src_root:
            return
        lineno = int(getattr(call, "lineno", 1))
        col = int(getattr(call, "col_offset", 0)) + 1
        detail = f"preprocessor .{method}({src_root}) precedes train_test_split"
        fitted_sources.setdefault(src_root, []).append((lineno, col, detail))
        if method == "fit_transform":
            for out_name in assigned_to:
                fitted_sources.setdefault(out_name, []).append((lineno, col, detail))
        elif method == "fit":
            for out_name in assigned_to:
                preproc_vars.add(out_name)

    def _handle_train_test_split(split_call: ast.Call) -> None:
        # 1) Detect previously fitted variables passed to train_test_split
        arg_roots = _collect_call_arg_roots(split_call)
        for root in sorted(arg_roots):
            for loc in fitted_sources.get(root, []):
                key = (loc[0], loc[1])
                if key not in reported_locs:
                    reported_locs.add(key)
                    hits.append(loc)
        # 2) Detect inline preprocessor .fit() / .fit_transform() nested directly inside train_test_split arguments
        arg_nodes: List[ast.AST] = list(split_call.args) + [kw.value for kw in split_call.keywords]
        for arg in arg_nodes:
            for sub in ast.walk(arg):
                if not isinstance(sub, ast.Call):
                    continue
                resolved = _resolve_target_method(sub.func, const_env, None, local_aliases)
                if resolved is None:
                    continue
                receiver, method = resolved
                if receiver is None or method not in ("fit", "fit_transform"):
                    continue
                if not _is_preprocessor_expr(receiver, preproc_vars, local_aliases):
                    continue
                x_arg = _extract_fit_x_arg(sub)
                if x_arg is None:
                    continue
                src_root = _root_var_name(x_arg) or "<expr>"
                lineno = int(getattr(sub, "lineno", 1))
                col = int(getattr(sub, "col_offset", 0)) + 1
                key = (lineno, col)
                if key not in reported_locs:
                    reported_locs.add(key)
                    hits.append(
                        (lineno, col, f"inline preprocessor .{method}({src_root}) inside train_test_split")
                    )

    def _walk_stmt(stmt: ast.stmt) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return

        assigned_names: List[str] = []
        value_expr: Optional[ast.AST] = None
        if isinstance(stmt, ast.Assign):
            assigned_names = _extract_assigned_names(stmt.targets)
            value_expr = stmt.value
        elif isinstance(stmt, ast.AnnAssign):
            assigned_names = _extract_assigned_names([stmt.target])
            value_expr = stmt.value
        elif isinstance(stmt, (ast.Expr, ast.Return)):
            value_expr = stmt.value

        if value_expr is not None:
            if _is_preprocessor_call(value_expr, local_aliases):
                for nm in assigned_names:
                    preproc_vars.add(nm)
            if isinstance(value_expr, ast.Call):
                cname = _call_name(value_expr.func, local_aliases)
                if cname == "train_test_split":
                    _handle_train_test_split(value_expr)
                else:
                    _record_fit_call(value_expr, assigned_names)
                    for sub in ast.walk(value_expr):
                        if isinstance(sub, ast.Call) and sub is not value_expr:
                            if _call_name(sub.func, local_aliases) == "train_test_split":
                                _handle_train_test_split(sub)
                            else:
                                _record_fit_call(sub, ())

        for child_body_attr in ("body", "orelse", "finalbody"):
            sub_body = getattr(stmt, child_body_attr, None)
            if isinstance(sub_body, list):
                for s in sub_body:
                    if isinstance(s, ast.stmt):
                        _walk_stmt(s)
        if isinstance(stmt, ast.Try):
            for h in stmt.handlers:
                for s in h.body:
                    _walk_stmt(s)
        if hasattr(ast, "Match") and isinstance(stmt, ast.Match):
            for c in stmt.cases:
                for s in c.body:
                    _walk_stmt(s)

    for st in stmts:
        _walk_stmt(st)
    return hits


def _check_call_lookahead(
    node: ast.Call,
    env: Mapping[str, object],
    bound_methods: Mapping[str, Tuple[ast.AST, str]],
    raw_hits: List[Tuple[str, int, int, str]],
    alias_map: Optional[Mapping[str, str]] = None,
) -> None:
    """Inspect a single ast.Call for LS-AST-001, 002, 003, 005, and 006."""
    resolved = _resolve_target_method(node.func, env, bound_methods, alias_map)
    if resolved is None:
        return
    receiver, method = resolved
    lineno = int(getattr(node, "lineno", 1))
    col = int(getattr(node, "col_offset", 0)) + 1
    kwargs = _resolve_call_kwargs(node, env)

    if method == "merge_asof":
        dir_val: Optional[str] = None
        if "direction" in kwargs and isinstance(kwargs["direction"], str):
            dir_val = kwargs["direction"]
        elif len(node.args) > 13:
            dir_val = _const_str(node.args[13], env)
        if dir_val is not None and dir_val.lower() in ("forward", "nearest"):
            raw_hits.append(
                (
                    "LS-AST-006",
                    lineno,
                    col,
                    f"merge_asof(..., direction={dir_val!r}) matches future timestamps",
                )
            )
        return

    if receiver is None:
        return

    if method == "shift":
        period_val: Optional[int] = None
        if node.args:
            period_val = _const_int(node.args[0], env)
        for k in ("periods", "n"):
            if k in kwargs and _is_real_int(kwargs[k]):
                period_val = int(kwargs[k])  # type: ignore[arg-type]
        if period_val is not None and period_val < 0:
            raw_hits.append(
                (
                    "LS-AST-001",
                    lineno,
                    col,
                    f".shift({period_val}) looks {abs(period_val)} step(s) ahead",
                )
            )

    elif method == "rolling":
        if kwargs.get("center") is True:
            raw_hits.append(
                (
                    "LS-AST-002",
                    lineno,
                    col,
                    ".rolling(..., center=True) uses future observations",
                )
            )

    elif method in ("bfill", "backfill"):
        raw_hits.append(
            (
                "LS-AST-003",
                lineno,
                col,
                f".{method}() propagates future values backward",
            )
        )

    elif method == "fillna":
        mval = kwargs.get("method")
        if mval is None and len(node.args) >= 2:
            mval = _const_str(node.args[1], env)
        if isinstance(mval, str) and mval.lower() in ("bfill", "backfill"):
            raw_hits.append(
                (
                    "LS-AST-003",
                    lineno,
                    col,
                    f".fillna(method={mval!r}) propagates future values backward",
                )
            )

    elif method == "interpolate":
        lval = kwargs.get("limit_direction")
        if isinstance(lval, str) and lval.lower() in ("backward", "both"):
            raw_hits.append(
                (
                    "LS-AST-003",
                    lineno,
                    col,
                    f".interpolate(limit_direction={lval!r}) uses future values",
                )
            )

    elif method in ("diff", "pct_change"):
        period_val = None
        if node.args:
            period_val = _const_int(node.args[0], env)
        for k in ("periods", "n"):
            if k in kwargs and _is_real_int(kwargs[k]):
                period_val = int(kwargs[k])  # type: ignore[arg-type]
        if period_val is not None and period_val < 0:
            raw_hits.append(
                (
                    "LS-AST-005",
                    lineno,
                    col,
                    f".{method}({period_val}) references future rows",
                )
            )


def _scan_expr_calls(
    expr: Optional[ast.AST],
    env: Mapping[str, object],
    bound_methods: Mapping[str, Tuple[ast.AST, str]],
    raw_hits: List[Tuple[str, int, int, str]],
    alias_map: Optional[Mapping[str, str]] = None,
) -> None:
    """Walk an expression subtree (without descending into nested def/class) and check calls."""
    if expr is None:
        return
    if isinstance(expr, ast.Lambda):
        lam_args = _extract_func_arg_names(expr.args)
        sub_env = {k: v for k, v in env.items() if k not in lam_args}
        sub_bound = {k: v for k, v in bound_methods.items() if k not in lam_args}
        sub_alias = {k: v for k, v in (alias_map or {}).items() if k not in lam_args}
        _scan_expr_calls(expr.body, sub_env, sub_bound, raw_hits, sub_alias)
        return
    if isinstance(expr, ast.Call):
        _check_call_lookahead(expr, env, bound_methods, raw_hits, alias_map)
    for child in ast.iter_child_nodes(expr):
        if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            _scan_expr_calls(child, env, bound_methods, raw_hits, alias_map)


def _scan_stmts_with_env(
    stmts: Sequence[ast.stmt],
    init_env: Mapping[str, object],
    init_bound: Mapping[str, Tuple[ast.AST, str]],
    raw_hits: List[Tuple[str, int, int, str]],
    init_aliases: Optional[Mapping[str, str]] = None,
) -> Tuple[Dict[str, object], Dict[str, Tuple[ast.AST, str]]]:
    """Walk a statement block in execution order with scoped constant, import-alias, and getattr-alias tracking."""
    env: Dict[str, object] = dict(init_env)
    bound: Dict[str, Tuple[ast.AST, str]] = dict(init_bound)
    aliases: Dict[str, str] = _collect_import_aliases_in_stmts(stmts, init_aliases)

    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in stmt.decorator_list:
                _scan_expr_calls(dec, env, bound, raw_hits, aliases)
            for d in (*stmt.args.defaults, *(x for x in stmt.args.kw_defaults if x is not None)):
                _scan_expr_calls(d, env, bound, raw_hits, aliases)
            arg_names = _extract_func_arg_names(stmt.args)
            child_env = {k: v for k, v in env.items() if k not in arg_names}
            child_bound = {k: v for k, v in bound.items() if k not in arg_names}
            child_aliases = {k: v for k, v in aliases.items() if k not in arg_names}
            for lineno, col, detail in _scan_scope_presplit(stmt.body, child_env, child_aliases):
                raw_hits.append(("LS-AST-004", lineno, col, detail))
            _scan_stmts_with_env(stmt.body, child_env, child_bound, raw_hits, child_aliases)
            env.pop(stmt.name, None)
            bound.pop(stmt.name, None)
            continue

        if isinstance(stmt, ast.ClassDef):
            for dec in stmt.decorator_list:
                _scan_expr_calls(dec, env, bound, raw_hits, aliases)
            for base in stmt.bases:
                _scan_expr_calls(base, env, bound, raw_hits, aliases)
            _scan_stmts_with_env(stmt.body, dict(env), dict(bound), raw_hits, dict(aliases))
            env.pop(stmt.name, None)
            bound.pop(stmt.name, None)
            continue

        if isinstance(stmt, ast.Assign):
            _scan_expr_calls(stmt.value, env, bound, raw_hits, aliases)
            val = _eval_const(stmt.value, env)
            ga = _resolve_getattr_call(stmt.value, env)
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    if val is not _UNRESOLVED:
                        env[target.id] = val
                    else:
                        env.pop(target.id, None)
                    if ga is not None:
                        bound[target.id] = ga
                    else:
                        bound.pop(target.id, None)
                else:
                    for nm in _extract_assigned_names([target]):
                        env.pop(nm, None)
                        bound.pop(nm, None)
            continue

        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                _scan_expr_calls(stmt.value, env, bound, raw_hits, aliases)
                val = _eval_const(stmt.value, env)
                ga = _resolve_getattr_call(stmt.value, env)
                if isinstance(stmt.target, ast.Name):
                    if val is not _UNRESOLVED:
                        env[stmt.target.id] = val
                    else:
                        env.pop(stmt.target.id, None)
                    if ga is not None:
                        bound[stmt.target.id] = ga
                    else:
                        bound.pop(stmt.target.id, None)
                else:
                    for nm in _extract_assigned_names([stmt.target]):
                        env.pop(nm, None)
                        bound.pop(nm, None)
            continue

        if isinstance(stmt, ast.AugAssign):
            _scan_expr_calls(stmt.value, env, bound, raw_hits, aliases)
            if isinstance(stmt.target, ast.Name):
                env.pop(stmt.target.id, None)
                bound.pop(stmt.target.id, None)
            continue

        if isinstance(stmt, ast.If):
            _scan_expr_calls(stmt.test, env, bound, raw_hits, aliases)
            b_env, b_bound = _scan_stmts_with_env(stmt.body, env, bound, raw_hits, aliases)
            e_env, e_bound = _scan_stmts_with_env(stmt.orelse, env, bound, raw_hits, aliases)
            # Keep only bindings that agree across both branches
            env = {k: v for k, v in b_env.items() if k in e_env and e_env[k] == v}
            bound = {k: v for k, v in b_bound.items() if k in e_bound and e_bound[k] == v}
            continue

        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            _scan_expr_calls(stmt.iter, env, bound, raw_hits, aliases)
            loop_vars = set(_extract_assigned_names([stmt.target]))
            for lv in loop_vars:
                env.pop(lv, None)
                bound.pop(lv, None)
            _scan_stmts_with_env(stmt.body, env, bound, raw_hits, aliases)
            _scan_stmts_with_env(stmt.orelse, env, bound, raw_hits, aliases)
            continue

        if isinstance(stmt, ast.While):
            _scan_expr_calls(stmt.test, env, bound, raw_hits, aliases)
            _scan_stmts_with_env(stmt.body, env, bound, raw_hits, aliases)
            _scan_stmts_with_env(stmt.orelse, env, bound, raw_hits, aliases)
            continue

        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                _scan_expr_calls(item.context_expr, env, bound, raw_hits, aliases)
                if item.optional_vars is not None:
                    for nm in _extract_assigned_names([item.optional_vars]):
                        env.pop(nm, None)
                        bound.pop(nm, None)
            env, bound = _scan_stmts_with_env(stmt.body, env, bound, raw_hits, aliases)
            continue

        if isinstance(stmt, ast.Try):
            _scan_stmts_with_env(stmt.body, env, bound, raw_hits, aliases)
            for h in stmt.handlers:
                h_env = dict(env)
                h_bound = dict(bound)
                if isinstance(h.name, str):
                    h_env.pop(h.name, None)
                    h_bound.pop(h.name, None)
                _scan_stmts_with_env(h.body, h_env, h_bound, raw_hits, aliases)
            _scan_stmts_with_env(stmt.orelse, env, bound, raw_hits, aliases)
            _scan_stmts_with_env(stmt.finalbody, env, bound, raw_hits, aliases)
            continue

        if hasattr(ast, "Match") and isinstance(stmt, ast.Match):
            _scan_expr_calls(stmt.subject, env, bound, raw_hits, aliases)
            for c in stmt.cases:
                if c.guard is not None:
                    _scan_expr_calls(c.guard, env, bound, raw_hits, aliases)
                _scan_stmts_with_env(c.body, env, bound, raw_hits, aliases)
            continue

        # Generic single statement (Expr, Return, Assert, Raise, Yield, etc.)
        for child in ast.iter_child_nodes(stmt):
            _scan_expr_calls(child, env, bound, raw_hits, aliases)

    return env, bound


def _scan_python_source_internal(
    source: str,
    *,
    file_label: str = "<memory>",
    min_severity: str = "warning",
) -> Tuple[List[Dict[str, object]], int, bool]:
    if min_severity not in SEVERITY_RANK:
        raise ValueError(f"min_severity must be one of {sorted(SEVERITY_RANK)}, got {min_severity!r}")
    min_rank = SEVERITY_RANK[min_severity]

    try:
        tree = ast.parse(source, filename=file_label)
    except SyntaxError:
        return [], 0, True

    lines = source.splitlines()
    ignored_lines = _extract_ignored_lines(source)
    module_aliases = _collect_import_aliases_in_stmts(tree.body)

    raw_hits: List[Tuple[str, int, int, str]] = []

    # Module-level pre-split scan (LS-AST-004)
    for lineno, col, detail in _scan_scope_presplit(tree.body, None, module_aliases):
        raw_hits.append(("LS-AST-004", lineno, col, detail))

    # Scoped walk for LS-AST-001..006 and nested-function LS-AST-004
    _scan_stmts_with_env(tree.body, {}, {}, raw_hits, module_aliases)

    findings: List[Dict[str, object]] = []
    seen: Set[Tuple[str, int, int, str]] = set()
    suppressed_lines_hit: Set[int] = set()

    for rule_id, lineno, col, detail in raw_hits:
        if lineno in ignored_lines:
            suppressed_lines_hit.add(lineno)
            continue
        rule = _RULE_MAP[rule_id]
        sev = rule["severity"]
        if SEVERITY_RANK[sev] < min_rank:
            continue
        key = (rule_id, lineno, col, detail)
        if key in seen:
            continue
        seen.add(key)
        snippet = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ""
        snippet_sha = hashlib.sha256(f"{rule_id}|{snippet}".encode("utf-8")).hexdigest()
        findings.append(
            {
                "column": col,
                "detail": detail,
                "file": file_label,
                "line": lineno,
                "rule_id": rule_id,
                "rule_name": rule["name"],
                "severity": sev,
                "snippet_sha256": snippet_sha,
            }
        )

    findings.sort(key=lambda r: (str(r["file"]), int(r["line"]), int(r["column"]), str(r["rule_id"])))
    return findings, len(suppressed_lines_hit), False


def scan_python_source_for_lookahead(
    source: str,
    *,
    file_label: str = "<memory>",
    min_severity: str = "warning",
) -> List[Dict[str, object]]:
    """Scan a Python source string via AST and return deterministic lookahead findings."""
    findings, _, _ = _scan_python_source_internal(source, file_label=file_label, min_severity=min_severity)
    return findings


def _iter_python_files(target: Path) -> List[Path]:
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    if target.is_file():
        return [target]
    files: List[Path] = []
    for root, dirs, filenames in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            if fn.endswith(".py"):
                files.append(Path(root) / fn)
    files.sort(key=lambda p: p.as_posix())
    return files


def _matches_exclude(rel_label: str, filename: str, exclude_globs: Sequence[str]) -> bool:
    for pat in exclude_globs:
        if fnmatch.fnmatch(rel_label, pat) or fnmatch.fnmatch(filename, pat):
            return True
    return False


def scan_path_for_ast_lookahead(
    target_path: str | os.PathLike[str],
    *,
    max_file_bytes: int = 1_048_576,
    exclude_globs: Sequence[str] = (),
    min_severity: str = "warning",
) -> Dict[str, object]:
    """Scan a Python file or directory for AST lookahead/pre-split leakage and emit canonical JSON receipt."""
    if max_file_bytes <= 0:
        raise ValueError(f"max_file_bytes must be > 0, got {max_file_bytes}")
    if min_severity not in SEVERITY_RANK:
        raise ValueError(f"min_severity must be one of {sorted(SEVERITY_RANK)}, got {min_severity!r}")

    target = Path(target_path)
    files = _iter_python_files(target)
    base_dir = target.parent if target.is_file() else target
    norm_excludes = tuple(str(g) for g in exclude_globs if str(g).strip())

    findings: List[Dict[str, object]] = []
    files_scanned = 0
    files_skipped_excluded = 0
    files_skipped_large = 0
    files_skipped_syntax_error = 0
    suppressed_lines_count = 0

    for fp in files:
        rel_label = fp.relative_to(base_dir).as_posix()
        if norm_excludes and _matches_exclude(rel_label, fp.name, norm_excludes):
            files_skipped_excluded += 1
            continue
        try:
            size = fp.stat().st_size
        except OSError:
            continue
        if size > max_file_bytes:
            files_skipped_large += 1
            continue
        source = fp.read_text(encoding="utf-8", errors="replace")
        file_findings, suppressed, had_syntax_err = _scan_python_source_internal(
            source, file_label=rel_label, min_severity=min_severity
        )
        if had_syntax_err:
            files_skipped_syntax_error += 1
            continue
        files_scanned += 1
        findings.extend(file_findings)
        suppressed_lines_count += suppressed

    findings.sort(key=lambda r: (str(r["file"]), int(r["line"]), int(r["column"]), str(r["rule_id"])))
    verdict = "AST_LOOKAHEAD_DETECTED" if findings else "AST_CLEAN"
    exit_code = 2 if findings else 0

    report: Dict[str, object] = {
        "exclude_globs": list(norm_excludes),
        "exit_code_recommended": exit_code,
        "files_scanned": files_scanned,
        "files_skipped_excluded": files_skipped_excluded,
        "files_skipped_large": files_skipped_large,
        "files_skipped_syntax_error": files_skipped_syntax_error,
        "findings": findings,
        "findings_count": len(findings),
        "min_severity": min_severity,
        "schema_version": "leakspec-ast-guard-v1.0",
        "suppressed_lines_count": suppressed_lines_count,
        "target_path": str(target_path),
        "verdict": verdict,
    }
    canon = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    report["receipt_sha256"] = hashlib.sha256(canon).hexdigest()
    return report


def build_ast_sarif_report(scan_report: Mapping[str, object]) -> Dict[str, object]:
    """Build an OASIS SARIF v2.1.0 report from an AST lookahead scan receipt."""
    from . import __version__

    rule_index_map = {r["id"]: idx for idx, r in enumerate(AST_LEAK_RULES)}
    sarif_rules = [
        {
            "helpUri": f"{REPO_URI}#{r['id'].lower()}",
            "id": r["id"],
            "shortDescription": {"text": r["description"]},
        }
        for r in AST_LEAK_RULES
    ]

    results: List[Dict[str, object]] = []
    for f in scan_report.get("findings", []):
        rule_id = str(f["rule_id"])
        file_uri = str(f["file"])
        line_no = int(f["line"])
        col_no = int(f["column"])
        detail = str(f["detail"])
        msg_txt = f"{f['rule_name']} at {file_uri}:{line_no}:{col_no} ({detail})."
        fp_hex = hashlib.sha256(
            f"{rule_id}|{file_uri}|{line_no}|{f['snippet_sha256']}".encode("utf-8")
        ).hexdigest()[:32]
        results.append(
            {
                "level": str(f.get("severity", "error")),
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": file_uri},
                            "region": {"startColumn": col_no, "startLine": line_no},
                        }
                    }
                ],
                "message": {"text": msg_txt},
                "partialFingerprints": {"primaryLocationLineHash": fp_hex},
                "properties": {
                    "detail": detail,
                    "snippet_sha256": f.get("snippet_sha256"),
                },
                "ruleId": rule_id,
                "ruleIndex": rule_index_map.get(rule_id, 0),
            }
        )

    return {
        "\x24schema": SARIF_SCHEMA_URI,
        "runs": [
            {
                "properties": {
                    "findings_count": scan_report.get("findings_count", 0),
                    "min_severity": scan_report.get("min_severity", "warning"),
                    "receipt_sha256": scan_report.get("receipt_sha256", ""),
                    "suppressed_lines_count": scan_report.get("suppressed_lines_count", 0),
                    "verdict": scan_report.get("verdict", "AST_CLEAN"),
                },
                "results": results,
                "tool": {
                    "driver": {
                        "informationUri": REPO_URI,
                        "name": "LeakSpec AST Lookahead Guard",
                        "rules": sarif_rules,
                        "version": __version__,
                    }
                },
            }
        ],
        "version": "2.1.0",
    }
