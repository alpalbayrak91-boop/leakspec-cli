# SPDX-License-Identifier: MIT
"""
Multivariate Feature-Store CSV Scanner, UTF-8 BOM Hygiene (LS29-D1),
Numeric-Epoch / Exact UTC ISO-8601 Fail-Closed Timestamp Monotonicity Gate
(closing LS27-D3a/D3b & LS29-D2), Holm-FWER / BH-FDR Gate,
and SARIF 2.1.0 Exporter.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Mapping, Sequence, Tuple

from .core import (
    _mean,
    _std,
    _validate_finite_real,
    _validate_finite_series,
    _validate_int_ge,
    audit_causality,
    mv_kk_joint_audit,
)
from .sarif_taxonomy import sanitize_sarif_uri

_UTC_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_NAIVE_EPOCH = datetime(1970, 1, 1)


def _parse_float(raw: str | None) -> float | None:
    if raw is None:
        return None
    s = raw.strip()
    if not s or s.lower() in {"nan", "na", "null", "none"}:
        return None
    try:
        val = float(s)
    except ValueError:
        return None
    return val if math.isfinite(val) else None


def _parse_iso_datetime(s: str) -> datetime | None:
    """Parse ISO-8601 date/datetime strings (handles trailing 'Z'/'z', +/-HH:MM offsets,
    fractional seconds, and space/'T' separators; Python 3.10+ compatible).
    """
    if len(s) < 10 or s[4] != "-" or s[7] != "-":
        return None
    cand = s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s
    try:
        return datetime.fromisoformat(cand)
    except ValueError:
        return None


def _time_sort_key(raw: str | None) -> Tuple[int, float | int, str]:
    """
    Typed timestamp comparator (closes LS27-D3b & LS29-D2):
      - Kind 0: Finite numeric epoch/bar strings ('0', '2', '10', '1700000000.5')
        compare numerically as (0, float_val, '') so '2' < '10'.
      - Kind 1: Timezone-aware ISO-8601 timestamps convert to exact UTC epoch
        microseconds (int) as (1, utc_us, '') so '11:00+03:00' (08:00Z) < '10:00Z'
        and '10:00:00Z' < '10:00:00.500Z'.
      - Kind 2: Timezone-naive ISO-8601 timestamps convert to exact naive epoch
        microseconds (int) as (2, naive_us, '').
      - Kind 3: Opaque lexical timestamps compare as (3, 0, stripped_str).
    """
    s = (raw or "").strip()
    num = _parse_float(s)
    if num is not None:
        return (0, num, "")
    dt = _parse_iso_datetime(s)
    if dt is not None:
        if dt.tzinfo is not None:
            dt_utc = dt.astimezone(timezone.utc)
            delta = dt_utc - _UTC_EPOCH
            utc_us = (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds
            return (1, utc_us, "")
        delta = dt - _NAIVE_EPOCH
        naive_us = (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds
        return (2, naive_us, "")
    return (3, 0, s)


def load_feature_store_csv(
    csv_path: str,
    target_col: str,
    feature_cols: Sequence[str] | None = None,
    time_col: str | None = None,
    sort_by_time: bool = False,
) -> Dict[str, object]:
    """
    Loads a time-ordered multivariate feature-store CSV with strict hygiene checks:
      - Strips UTF-8 BOM (utf-8-sig) so Excel/Windows CSV headers match cleanly (LS29-D1).
      - Verifies numeric/UTC-ISO-8601 timestamp monotonicity (or sorts when sort_by_time=True)
        and flags mixed incompatible timestamp representations (LS29-D2).
      - Drops rows with non-finite/missing numeric values and logs exact drop count.
      - Auto-discovers numeric feature columns when feature_cols is omitted.
    """
    if Path(csv_path).is_symlink():
        raise ValueError(f"Symlink CSV target rejected (fail-closed): {csv_path}")
    with open(csv_path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames is None:
            raise ValueError(f"CSV file has no header: {csv_path}")
        headers = [h.lstrip("\ufeff") if isinstance(h, str) else h for h in reader.fieldnames]
        seen_hdrs: set[str] = set()
        dup_hdrs: List[str] = []
        for h in headers:
            if not isinstance(h, str) or not h.strip():
                raise ValueError(f"Empty or non-string CSV header column detected in {csv_path}: {headers}")
            if h in seen_hdrs and h not in dup_hdrs:
                dup_hdrs.append(h)
            seen_hdrs.add(h)
        if dup_hdrs:
            raise ValueError(f"Duplicate CSV header column(s) detected in {csv_path}: {dup_hdrs}")
        reader.fieldnames = headers
        if target_col not in headers:
            raise ValueError(f"target_col '{target_col}' not found in headers: {headers}")
        if time_col and time_col not in headers:
            raise ValueError(f"time_col '{time_col}' not found in headers: {headers}")
        raw_rows = list(reader)

    if feature_cols:
        selected_cols = list(feature_cols)
        missing = [c for c in selected_cols if c not in headers]
        if missing:
            raise ValueError(f"feature_cols missing from CSV: {missing}")
    else:
        excluded = {target_col}
        if time_col:
            excluded.add(time_col)
        selected_cols = [h for h in headers if h not in excluded]

    monotonic_ok = True
    non_monotonic_events = 0
    mixed_timestamp_formats = False
    missing_timestamp_rows = 0
    if time_col:
        _missing_ts_tokens = {"", "nan", "na", "null", "none"}
        for r in raw_rows:
            raw_ts = (r.get(time_col) or "").strip()
            if raw_ts.lower() in _missing_ts_tokens:
                missing_timestamp_rows += 1
        if missing_timestamp_rows > 0:
            monotonic_ok = False
            non_monotonic_events += missing_timestamp_rows
        seen_kinds = {
            _time_sort_key(r.get(time_col))[0]
            for r in raw_rows
            if (r.get(time_col) or "").strip().lower() not in _missing_ts_tokens
        }
        if len(seen_kinds) > 1:
            mixed_timestamp_formats = True
            monotonic_ok = False
            non_monotonic_events += 1
        if sort_by_time and not mixed_timestamp_formats and missing_timestamp_rows == 0:
            raw_rows.sort(key=lambda r: _time_sort_key(r.get(time_col)))
        prev_key: Tuple[int, float | int, str] | None = None
        for r in raw_rows:
            raw_ts = (r.get(time_col) or "").strip()
            if raw_ts.lower() in _missing_ts_tokens:
                continue
            cur_key = _time_sort_key(raw_ts)
            if prev_key is not None and cur_key < prev_key:
                monotonic_ok = False
                non_monotonic_events += 1
            prev_key = cur_key

    target_vals: List[float] = []
    feat_vals: Dict[str, List[float]] = {c: [] for c in selected_cols}
    dropped_rows = 0
    for r in raw_rows:
        tv = _parse_float(r.get(target_col))
        if tv is None:
            dropped_rows += 1
            continue
        parsed_row: List[float] = []
        ok = True
        for c in selected_cols:
            fv = _parse_float(r.get(c))
            if fv is None:
                ok = False
                break
            parsed_row.append(fv)
        if not ok:
            dropped_rows += 1
            continue
        target_vals.append(tv)
        for c, fv in zip(selected_cols, parsed_row):
            feat_vals[c].append(fv)

    return {
        "csv_path": csv_path,
        "target_col": target_col,
        "time_col": time_col,
        "feature_cols": selected_cols,
        "n_raw_rows": len(raw_rows),
        "n_valid_rows": len(target_vals),
        "n_dropped_rows": dropped_rows,
        "timestamp_monotonic": monotonic_ok,
        "non_monotonic_events": non_monotonic_events,
        "mixed_timestamp_formats": mixed_timestamp_formats,
        "missing_timestamp_rows": missing_timestamp_rows,
        "target": target_vals,
        "features": feat_vals,
    }


def holm_bonferroni_adjust(p_items: Sequence[Tuple[str, float]]) -> Dict[str, float]:
    """Step-down Holm-Bonferroni FWER adjusted p-values."""
    m = len(p_items)
    if m == 0:
        return {}
    ordered = sorted(p_items, key=lambda kv: kv[1])
    adj: Dict[str, float] = {}
    running_max = 0.0
    for rank, (key, pval) in enumerate(ordered):
        cand = min(1.0, pval * (m - rank))
        running_max = max(running_max, cand)
        adj[key] = running_max
    return adj


def benjamini_hochberg_fdr(p_items: Sequence[Tuple[str, float]]) -> Dict[str, float]:
    """Step-up Benjamini-Hochberg FDR q-values for feature triage."""
    m = len(p_items)
    if m == 0:
        return {}
    ordered = sorted(p_items, key=lambda kv: kv[1])
    q_rev = [0.0] * m
    running_min = 1.0
    for idx in range(m - 1, -1, -1):
        _, pval = ordered[idx]
        cand = min(1.0, pval * m / float(idx + 1))
        running_min = min(running_min, cand)
        q_rev[idx] = running_min
    return {ordered[i][0]: q_rev[i] for i in range(m)}


def audit_feature_store(
    target: Sequence[float],
    features: Mapping[str, Sequence[float]],
    alpha: float = 0.01,
    ar_p: int = 6,
    causal_lags: int = 10,
    acausal_lags: int = 16,
    sumrule_horizon: int = 24,
    enable_mv_kk: bool = True,
    source_label: str = "in_memory",
) -> Dict[str, object]:
    """
    Audits a multivariate feature store (d features against target) using:
      - Univariate 3-Layer KK-CAUSALSPEC per feature (IP-KK + NL2-KK + SUMRULE-KK + Pinning)
      - Layer 4 MV-KK Joint Cholesky-Whitened Hotelling-Martingale across active features
      - Store-level Holm-Bonferroni FWER gate (m = d_active + 1) + per-feature BH-FDR triage
    """
    alpha_f = _validate_finite_real(alpha, "alpha")
    if not (0.0 < alpha_f < 1.0):
        raise ValueError(f"alpha must be in (0.0, 1.0), got {alpha!r}")
    _validate_int_ge(ar_p, "ar_p", 0)
    _validate_int_ge(causal_lags, "causal_lags", 0)
    _validate_int_ge(acausal_lags, "acausal_lags", 1)
    _validate_int_ge(sumrule_horizon, "sumrule_horizon", 1)
    target = _validate_finite_series(target, "target")

    active_features: Dict[str, Sequence[float]] = {}
    skipped_features: Dict[str, str] = {}
    for fname, series in features.items():
        clean_series = _validate_finite_series(series, f"features[{fname}]")
        if _std(clean_series) < 1e-12:
            skipped_features[fname] = "CONSTANT_ZERO_VARIANCE"
        else:
            active_features[fname] = clean_series

    raw_results: Dict[str, Dict[str, object]] = {}
    p_items_features: List[Tuple[str, float]] = []
    for fname, series in active_features.items():
        res = audit_causality(
            target,
            series,
            alpha=alpha,
            ar_p=ar_p,
            causal_lags=causal_lags,
            acausal_lags=acausal_lags,
            sumrule_horizon=sumrule_horizon,
        )
        raw_results[fname] = res
        p_items_features.append((fname, float(res["p_fwer_min"])))

    mv_res: Dict[str, object] = (
        mv_kk_joint_audit(
            target,
            active_features,
            ar_p=ar_p,
            causal_lags=causal_lags,
            acausal_lags=acausal_lags,
        )
        if enable_mv_kk and len(active_features) >= 2
        else {
            "active": False,
            "reason": "DISABLED_OR_SINGLE_FEATURE",
            "d_active": len(active_features),
            "p_mv_peak": 1.0,
            "p_mv_total": 1.0,
            "p_mv_min": 1.0,
            "best_lag": 0,
            "best_t2": 0.0,
            "q_total": 0.0,
            "top_suspects": [],
            "attribution_z_at_best_lag": {},
        }
    )

    store_p_items = list(p_items_features)
    if mv_res.get("active"):
        store_p_items.append(("__MV_KK_JOINT__", float(mv_res["p_mv_min"])))

    holm_store = holm_bonferroni_adjust(store_p_items)
    bh_features = benjamini_hochberg_fdr(p_items_features)

    feature_rows: List[Dict[str, object]] = []
    leaked_features: List[str] = []
    for fname in features.keys():
        if fname in skipped_features:
            feature_rows.append({
                "feature": fname,
                "status": "SKIPPED",
                "reason": skipped_features[fname],
                "verdict": "SKIPPED_CONSTANT",
                "p_univariate_fwer": 1.0,
                "p_store_holm": 1.0,
                "q_bh_fdr": 1.0,
                "dominant_trigger": "NONE",
                "estimated_leak_lag": 0,
                "dominant_z": 0.0,
            })
            continue
        res = raw_results[fname]
        p_uni = float(res["p_fwer_min"])
        p_holm = float(holm_store[fname])
        q_bh = float(bh_features[fname])
        pinned = bool(res["global_pinning"]["pinned"])
        is_leaked = (p_holm < alpha) or pinned
        if is_leaked:
            leaked_features.append(fname)
        feature_rows.append({
            "feature": fname,
            "status": "AUDITED",
            "verdict": "LEAK_DETECTED" if is_leaked else "CAUSAL_CLEAN",
            "p_univariate_fwer": round(p_uni, 8),
            "p_store_holm": round(p_holm, 8),
            "q_bh_fdr": round(q_bh, 8),
            "dominant_trigger": str(res["dominant_trigger"]),
            "estimated_leak_lag": int(res["estimated_leak_lag"]),
            "dominant_z": round(float(res["dominant_z"]), 3),
            "global_pin_mode": str(res["global_pinning"]["mode"]),
            "linear_kk_defect_ratio": round(float(res["linear_kk"]["kk_spectral"]["kk_defect_ratio"]), 6),
            "sumrule_z": round(float(res["linear_kk"]["z_sumrule"]), 3),
        })

    mv_p_holm = float(holm_store.get("__MV_KK_JOINT__", 1.0))
    mv_triggered = bool(mv_res.get("active") and (mv_p_holm < alpha))
    joint_only_detection = mv_triggered and (len(leaked_features) == 0)
    store_leaked = bool(leaked_features) or mv_triggered

    min_required_samples = max(ar_p + causal_lags + acausal_lags + 2, 24)
    coverage_findings: List[Dict[str, object]] = []
    if len(active_features) == 0:
        coverage_findings.append({
            "rule_id": "LS-DATA-001",
            "severity": "error",
            "reason": "ZERO_ACTIVE_FEATURES",
            "d_total_features": len(features),
            "d_skipped_features": len(skipped_features),
            "detail": (
                f"Zero active features audited (d_total={len(features)}, "
                f"d_skipped={len(skipped_features)}): fail-closed coverage gate "
                f"prevents silent CAUSAL_CLEAN bypass."
            ),
        })
    if len(target) < min_required_samples:
        coverage_findings.append({
            "rule_id": "LS-DATA-001",
            "severity": "error",
            "reason": "INSUFFICIENT_SAMPLES",
            "n_samples": len(target),
            "min_required_samples": min_required_samples,
            "detail": (
                f"Insufficient sample count (n_samples={len(target)} < "
                f"min_required={min_required_samples}): causal lag regression "
                f"lacks statistical power and fails closed."
            ),
        })
    if _std(target) < 1e-12:
        coverage_findings.append({
            "rule_id": "LS-DATA-001",
            "severity": "error",
            "reason": "CONSTANT_ZERO_VARIANCE_TARGET",
            "n_samples": len(target),
            "detail": (
                "Degenerate constant target series (std < 1e-12): "
                "causal identifiability fails closed."
            ),
        })

    if store_leaked:
        store_verdict = "LEAK_DETECTED"
        exit_code_recommended = 2
    elif coverage_findings:
        store_verdict = "INSUFFICIENT_DATA"
        exit_code_recommended = 3
    else:
        store_verdict = "CAUSAL_CLEAN"
        exit_code_recommended = 0

    report: Dict[str, object] = {
        "schema_version": "kk-causalspec-v2.0",
        "source": source_label,
        "n_samples": len(target),
        "d_total_features": len(features),
        "d_active_features": len(active_features),
        "d_skipped_features": len(skipped_features),
        "alpha_store_fwer": alpha,
        "store_verdict": store_verdict,
        "exit_code_recommended": exit_code_recommended,
        "coverage_findings": coverage_findings,
        "leaked_feature_count": len(leaked_features),
        "leaked_features": leaked_features,
        "joint_only_stealth_leak": joint_only_detection,
        "mv_kk_joint": {
            **mv_res,
            "p_store_holm": round(mv_p_holm, 12),
            "triggered": mv_triggered,
        },
        "features": feature_rows,
    }
    canon = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    report["receipt_sha256"] = hashlib.sha256(canon).hexdigest()
    return report


def audit_csv_file(
    csv_path: str,
    target_col: str,
    feature_cols: Sequence[str] | None = None,
    time_col: str | None = None,
    sort_by_time: bool = False,
    alpha: float = 0.01,
    ar_p: int = 6,
    causal_lags: int = 10,
    acausal_lags: int = 16,
    sumrule_horizon: int = 24,
    enable_mv_kk: bool = True,
) -> Dict[str, object]:
    """
    Loads CSV feature store and runs full KK-CAUSALSPEC multivariate audit.
    Fails closed with LS-TIME-001 (store_verdict='LEAK_DETECTED', exit_code=2)
    whenever time_col is non-monotonic (including UTC timezone inversion or mixed
    tz-aware/naive formats) and sort_by_time=False (closes LS27-D3a & LS29-D2).
    """
    loaded = load_feature_store_csv(
        csv_path=csv_path,
        target_col=target_col,
        feature_cols=feature_cols,
        time_col=time_col,
        sort_by_time=sort_by_time,
    )
    report = audit_feature_store(
        target=loaded["target"],
        features=loaded["features"],
        alpha=alpha,
        ar_p=ar_p,
        causal_lags=causal_lags,
        acausal_lags=acausal_lags,
        sumrule_horizon=sumrule_horizon,
        enable_mv_kk=enable_mv_kk,
        source_label=csv_path,
    )
    ts_mono = bool(loaded["timestamp_monotonic"])
    non_mono_cnt = int(loaded["non_monotonic_events"])
    mixed_fmt = bool(loaded["mixed_timestamp_formats"])
    missing_ts = int(loaded["missing_timestamp_rows"])
    report["csv_metadata"] = {
        "target_col": loaded["target_col"],
        "time_col": loaded["time_col"],
        "n_raw_rows": loaded["n_raw_rows"],
        "n_valid_rows": loaded["n_valid_rows"],
        "n_dropped_rows": loaded["n_dropped_rows"],
        "timestamp_monotonic": ts_mono,
        "non_monotonic_events": non_mono_cnt,
        "mixed_timestamp_formats": mixed_fmt,
        "missing_timestamp_rows": missing_ts,
    }
    if time_col is not None and not ts_mono:
        report["timestamp_violation"] = True
        if missing_ts > 0:
            detail_msg = (
                f"Missing or null timestamp value(s) in column '{time_col}': "
                f"{missing_ts} row(s) lack a valid point-in-time timestamp."
            )
        elif mixed_fmt:
            detail_msg = (
                f"Ambiguous mixed timestamp representations (e.g. tz-aware + naive) in column '{time_col}'."
            )
        else:
            detail_msg = (
                f"Point-in-time timestamp monotonicity violation in column '{time_col}': "
                f"{non_mono_cnt} out-of-order transition(s) invert future/past lag direction."
            )
        report["temporal_findings"] = [
            {
                "rule_id": "LS-TIME-001",
                "severity": "error",
                "time_col": time_col,
                "non_monotonic_events": non_mono_cnt,
                "mixed_timestamp_formats": mixed_fmt,
                "detail": detail_msg,
            }
        ]
        report["store_verdict"] = "LEAK_DETECTED"
        report["exit_code_recommended"] = 2

    report_copy = {k: v for k, v in report.items() if k != "receipt_sha256"}
    canon = json.dumps(report_copy, sort_keys=True, separators=(",", ":")).encode("utf-8")
    report["receipt_sha256"] = hashlib.sha256(canon).hexdigest()
    return report


def build_sarif_report(audit_report: Mapping[str, object]) -> Dict[str, object]:
    """Builds a GitHub Code Scanning compliant SARIF 2.1.0 document from a store audit report."""
    from . import __version__
    source_uri = sanitize_sarif_uri(audit_report.get("source", "feature_store.csv"), fallback="feature_store.csv")
    repo_uri = "https://github.com/alpalbayrak91-boop/leakspec-cli"
    results: List[Dict[str, object]] = []

    for cf in audit_report.get("coverage_findings", []):
        msg_c = str(cf.get("detail", "Insufficient data coverage for causal audit."))
        reason_c = str(cf.get("reason", "COVERAGE_FAIL_CLOSED"))
        fp_c = hashlib.sha256(
            f"LS-DATA-001|{source_uri}|reason={reason_c}|{msg_c}".encode("utf-8")
        ).hexdigest()[:32]
        results.append({
            "ruleId": "LS-DATA-001",
            "ruleIndex": 3,
            "level": "error",
            "message": {"text": msg_c},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": source_uri},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": fp_c,
            },
            "properties": {
                "reason": reason_c,
                "n_samples": audit_report.get("n_samples"),
                "d_active_features": audit_report.get("d_active_features"),
            },
        })

    for tf in audit_report.get("temporal_findings", []):
        msg_t = str(tf.get("detail", "Point-in-time timestamp monotonicity violation."))
        fp_t = hashlib.sha256(
            f"LS-TIME-001|{source_uri}|time_col={tf.get('time_col')}|{msg_t}".encode("utf-8")
        ).hexdigest()[:32]
        results.append({
            "ruleId": "LS-TIME-001",
            "ruleIndex": 2,
            "level": "error",
            "message": {"text": msg_t},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": source_uri},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": fp_t,
            },
            "properties": {
                "time_col": tf.get("time_col"),
                "non_monotonic_events": tf.get("non_monotonic_events"),
            },
        })

    for row in audit_report.get("features", []):
        if row.get("verdict") == "LEAK_DETECTED":
            fname = row["feature"]
            trig = row["dominant_trigger"]
            lag = row["estimated_leak_lag"]
            p_h = row["p_store_holm"]
            q_bh = row["q_bh_fdr"]
            msg_txt = (
                f"Lookahead leakage detected in feature '{fname}' "
                f"(trigger={trig}, lag={lag}, p_holm={p_h}, q_bh={q_bh})."
            )
            fp_hex = hashlib.sha256(
                f"LEAKSPEC-KK-UNIVARIATE|{source_uri}|feature={fname}|{msg_txt}".encode("utf-8")
            ).hexdigest()[:32]
            results.append({
                "ruleId": "LEAKSPEC-KK-UNIVARIATE",
                "ruleIndex": 0,
                "level": "error",
                "message": {"text": msg_txt},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": source_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": fp_hex,
                },
                "properties": {
                    "feature": fname,
                    "dominant_trigger": trig,
                    "estimated_leak_lag": lag,
                    "p_store_holm": p_h,
                    "q_bh_fdr": q_bh,
                },
            })

    mv = audit_report.get("mv_kk_joint", {})
    if mv.get("triggered"):
        suspects = mv.get("top_suspects", [])
        msg_mv = (
            f"Multivariate joint lookahead detected by MV-KK "
            f"(best_lag={mv.get('best_lag')}, T2={mv.get('best_t2')}, "
            f"p_holm={mv.get('p_store_holm')}, top_suspects={suspects})."
        )
        fp_mv = hashlib.sha256(
            f"LEAKSPEC-MV-KK-JOINT|{source_uri}|mv_joint|{msg_mv}".encode("utf-8")
        ).hexdigest()[:32]
        results.append({
            "ruleId": "LEAKSPEC-MV-KK-JOINT",
            "ruleIndex": 1,
            "level": "error",
            "message": {"text": msg_mv},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": source_uri},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": fp_mv,
            },
            "properties": {
                "best_lag": mv.get("best_lag"),
                "best_t2": mv.get("best_t2"),
                "top_suspects": suspects,
            },
        })

    return {
        "\x24schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LeakSpec KK-CAUSALSPEC",
                        "version": __version__,
                        "informationUri": repo_uri,
                        "rules": [
                            {
                                "id": "LEAKSPEC-KK-UNIVARIATE",
                                "helpUri": f"{repo_uri}#leakspec-kk-univariate",
                                "shortDescription": {
                                    "text": "Univariate Kramers-Kronig spectral lookahead leakage in feature column"
                                },
                            },
                            {
                                "id": "LEAKSPEC-MV-KK-JOINT",
                                "helpUri": f"{repo_uri}#leakspec-mv-kk-joint",
                                "shortDescription": {
                                    "text": "Multivariate Hotelling-Martingale joint/cancellation lookahead leakage"
                                },
                            },
                            {
                                "id": "LS-TIME-001",
                                "helpUri": f"{repo_uri}#ls-time-001",
                                "shortDescription": {
                                    "text": "Timestamp ordering inversion or point-in-time availability leak"
                                },
                            },
                            {
                                "id": "LS-DATA-001",
                                "helpUri": f"{repo_uri}#ls-data-001",
                                "shortDescription": {
                                    "text": "Fail-closed coverage gate: zero active features, degenerate target, or insufficient sample length"
                                },
                            },
                        ],
                    }
                },
                "results": results,
                "properties": {
                    "store_verdict": audit_report.get("store_verdict"),
                    "receipt_sha256": audit_report.get("receipt_sha256"),
                },
            }
        ],
    }


def _student_t_draw(rng: random.Random, df: int = 5) -> float:
    z = rng.gauss(0.0, 1.0)
    c2 = sum(rng.gauss(0.0, 1.0) ** 2 for _ in range(df))
    scale = math.sqrt((df - 2.0) / df) if df > 2 else 1.0
    return z / math.sqrt(c2 / df) * scale


def _gen_ar1_garch(rng: random.Random, n: int, phi: float = 0.88, heavy_tail: bool = True) -> List[float]:
    x = [0.0] * n
    h = 1.0
    prev_e = 0.0
    for t in range(n):
        h = 0.08 + 0.14 * (prev_e * prev_e) + 0.78 * h
        eps = _student_t_draw(rng, 5) if heavy_tail else rng.gauss(0.0, 1.0)
        e = math.sqrt(h) * eps
        x[t] = (phi * x[t - 1] if t > 0 else 0.0) + e
        prev_e = e
    return x


def _causal_ema(x: Sequence[float], alpha: float) -> List[float]:
    y = [0.0] * len(x)
    acc = 0.0
    for t, v in enumerate(x):
        acc = alpha * v + (1.0 - alpha) * acc
        y[t] = acc
    return y


def _filtfilt_ema(x: Sequence[float], alpha: float) -> List[float]:
    fwd = _causal_ema(x, alpha)
    return list(reversed(_causal_ema(list(reversed(fwd)), alpha)))


def _expanding_z(xs: Sequence[float]) -> List[float]:
    out = [0.0] * len(xs)
    s1 = 0.0
    s2 = 0.0
    for i, v in enumerate(xs):
        s1 += v
        s2 += v * v
        if i >= 5:
            m = s1 / (i + 1)
            var = max(s2 / (i + 1) - m * m, 1e-6)
            out[i] = (v - m) / math.sqrt(var)
    return out


def generate_synthetic_d10_csv(
    csv_path: str,
    mode: str = "mixed",
    n_rows: int = 2000,
    seed: int = 20261125,
) -> Dict[str, object]:
    """
    Generates a realistic d=10 feature-store CSV for benchmark verification.
    """
    rng = random.Random(seed)
    target = _gen_ar1_garch(rng, n_rows, phi=0.88, heavy_tail=True)
    eps = [rng.gauss(0.0, 0.45) for _ in range(n_rows)]
    features: Dict[str, List[float]] = {}
    expected_leaks: List[str] = []

    if mode == "mixed":
        features["f01_causal_ema"] = [v + 0.3 * rng.gauss(0.0, 1.0) for v in _causal_ema(target, 0.25)]
        f_allpass = [0.0] * n_rows
        for t in range(3, n_rows):
            f_allpass[t] = 0.6 * f_allpass[t - 1] + target[t - 3] - 0.6 * target[t - 2] + 0.2 * eps[t]
        features["f02_causal_allpass"] = f_allpass
        f_garch = [0.0] * n_rows
        h_est = 1.0
        for t in range(1, n_rows):
            h_est = 0.08 + 0.14 * (target[t - 1] ** 2) + 0.78 * h_est
            f_garch[t] = (target[t - 1] / math.sqrt(h_est)) + 0.3 * rng.gauss(0.0, 0.6)
        features["f03_causal_garch_vol"] = f_garch
        x_shifted = [v + 3.5 for v in target]
        features["f04_causal_expanding_z"] = _expanding_z(x_shifted)
        features["f05_causal_momentum_lag3"] = [
            (target[t] - target[t - 3] if t >= 3 else 0.0) + 0.4 * rng.gauss(0.0, 1.0)
            for t in range(n_rows)
        ]

        features["f06_leak_shift_1bar"] = [
            0.8 * target[t] + (0.16 * target[t + 1] if t + 1 < n_rows else 0.0) + eps[t]
            for t in range(n_rows)
        ]
        features["f07_leak_filtfilt_ema"] = [
            v + 0.25 * e for v, e in zip(_filtfilt_ema(target, 0.35), eps)
        ]
        innov = [target[t] - (0.88 * target[t - 1] if t > 0 else 0.0) for t in range(n_rows)]
        features["f08_leak_nl2_future_vol"] = [
            innov[t] * (1.0 + 0.95 * (abs(innov[t + 1]) if t + 1 < n_rows else 0.0)) + 0.25 * rng.gauss(0.0, 0.5)
            for t in range(n_rows)
        ]
        features["f09_leak_diffuse_24bar"] = [
            target[t] - (0.95 * _mean(target[t + 1 : min(n_rows, t + 25)]) if t + 1 < n_rows else 0.0) + 0.3 * eps[t]
            for t in range(n_rows)
        ]
        mx_s, sx_s = _mean(x_shifted), _std(x_shifted)
        features["f10_leak_global_scaler"] = [(v - mx_s) / sx_s for v in x_shifted]
        expected_leaks = [
            "f06_leak_shift_1bar",
            "f07_leak_filtfilt_ema",
            "f08_leak_nl2_future_vol",
            "f09_leak_diffuse_24bar",
            "f10_leak_global_scaler",
        ]
    elif mode == "stealth_joint":
        common_z = [rng.gauss(0.0, 8.0) for _ in range(n_rows)]
        for k in range(1, 9):
            alpha_k = 0.1 + 0.08 * k
            ema_k = _causal_ema(target, alpha_k)
            features[f"f0{k}_causal"] = [v + rng.gauss(0.0, 0.7) for v in ema_k]
        features["f09_stealth_leg_a"] = [
            common_z[t] + (0.18 * target[t + 1] if t + 1 < n_rows else 0.0) + rng.gauss(0.0, 0.25)
            for t in range(n_rows)
        ]
        features["f10_stealth_leg_b"] = [
            -common_z[t] + (0.18 * target[t + 1] if t + 1 < n_rows else 0.0) + rng.gauss(0.0, 0.25)
            for t in range(n_rows)
        ]
        expected_leaks = ["f09_stealth_leg_a", "f10_stealth_leg_b"]
    elif mode == "clean":
        common_z = [rng.gauss(0.0, 5.0) for _ in range(n_rows)]
        for k in range(1, 9):
            alpha_k = 0.08 + 0.09 * k
            ema_k = _causal_ema(target, alpha_k)
            features[f"f0{k}_causal"] = [v + rng.gauss(0.0, 0.7) for v in ema_k]
        features["f09_causal_pair_a"] = [common_z[t] + rng.gauss(0.0, 0.3) for t in range(n_rows)]
        features["f10_causal_pair_b"] = [-common_z[t] + rng.gauss(0.0, 0.3) for t in range(n_rows)]
        expected_leaks = []
    else:
        raise ValueError(f"Unsupported synthetic mode: {mode}")

    t0 = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
    cols = ["ts", "target_ret"] + list(features.keys())
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(cols)
        for i in range(n_rows):
            ts = (t0 + timedelta(hours=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
            row = [ts, f"{target[i]:.8f}"] + [f"{features[c][i]:.8f}" for c in features.keys()]
            writer.writerow(row)

    return {
        "csv_path": csv_path,
        "mode": mode,
        "n_rows": n_rows,
        "d_features": len(features),
        "expected_leaks": expected_leaks,
    }
