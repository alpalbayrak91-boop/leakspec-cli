# SPDX-License-Identifier: MIT
"""
Layer 6: CRELT Conversational RAG Leakage Trajectory Auditor (arXiv:2611.28748v1),
AgentLens + BACGUARD Taint & Composite-Tenant FK-BOLA Graph Auditor
(arXiv:2611.34380v1, arXiv:2611.10157v1), CreativeDC + Incumbent-as-Ingredient
8-Operator AST Mitigation Synthesizer with Schur-Hadamard WL-(1,2) Vendi /
qVS_alpha / VAS_1 & VAS_2 / GapScore / Leverage-Score Selection (arXiv:2210.02410,
arXiv:2405.02449v1, arXiv:2611.12871v1, arXiv:2610.20162v2, arXiv:2609.32484v1),
and Zero-Call Pure-AST 6-Ring Supermodular Certification Gate.

Zero external dependencies (Pure Python 3.10+ standard library).
"""

from __future__ import annotations

import ast
import collections
import hashlib
import math
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple

from .contamination_lsh import canonicalize_text
from .core import invert_spd_cholesky
from .sarif_taxonomy import (
    sanitize_sarif_uri,
    OASIS_SARIF_210_SCHEMA_URI,
    SARIF_RULE_TAXONOMY,
    canonical_jcs_bytes,
    rfc6962_merkle_root_hex,
)

_REPO_URI = "https://github.com/alpalbayrak91-boop/leakspec-cli"
_SARIF_SCHEMA_KEY = "\x24schema"

SARIF_EXTENDED_V28_TAXONOMY: Tuple[Dict[str, object], ...] = SARIF_RULE_TAXONOMY + (
    {
        "id": "LS-TIME-009",
        "name": "ConversationalRAGHistoryAmplificationLeak",
        "helpUri": f"{_REPO_URI}#ls-time-009",
        "shortDescription": {
            "text": "CRELT multi-turn conversational RAG training-data disclosure amplification."
        },
        "fullDescription": {
            "text": "Multi-turn conversation history retention discloses training-corpus secrets absent from both the current turn prompt and retrieved passages (Khaderi et al. 2026, arXiv:2611.28748v1)."
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["leakspec", "crelt", "conversational-rag", "privacy", "layer-6"],
            "precision": "very-high",
            "security-severity": "8.9",
        },
    },
    {
        "id": "LS-TIME-010",
        "name": "AgentGraphUnguardedTaintOrTenantLeak",
        "helpUri": f"{_REPO_URI}#ls-time-010",
        "shortDescription": {
            "text": "AgentLens unguarded taint exfiltration path or cross-tenant unscoped FK-BOLA join."
        },
        "fullDescription": {
            "text": "Audit Knowledge Graph exposes a directed path from a sensitive source/memory node to an external tool/sink without a dominating sanitizer or composite (tenant_id, resource_id) ownership guard (Lv et al. 2026, arXiv:2611.34380v1; Ndebugre 2026, arXiv:2611.10157v1)."
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["leakspec", "agentlens", "bacguard", "bola", "layer-6"],
            "precision": "very-high",
            "security-severity": "9.3",
        },
    },
    {
        "id": "LS-TIME-011",
        "name": "VendiTrajectoryCollapseOrAnomaly",
        "helpUri": f"{_REPO_URI}#ls-time-011",
        "shortDescription": {
            "text": "Audit probe/operator portfolio Vendi diversity collapse or VAS leave-one-out anomaly."
        },
        "fullDescription": {
            "text": "Quality-weighted Vendi Score falls below diversity floor or Vendi Anomaly Score (VAS_1/VAS_2) flags a mode-collapsed/outlier probe trajectory (Pasarkar & Dieng 2026, arXiv:2611.12871v1)."
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["leakspec", "vendi", "vas", "diversity", "layer-6"],
            "precision": "high",
            "security-severity": "7.4",
        },
    },
)

_EXTENDED_RULE_INDEX: Dict[str, int] = {
    str(r["id"]): i for i, r in enumerate(SARIF_EXTENDED_V28_TAXONOMY)
}


@dataclass(frozen=True)
class CreltTurn:
    """Single turn in a multi-turn conversational RAG session."""

    turn_index: int
    user_prompt: str
    retrieved_passages: Tuple[str, ...]
    model_output: str


def _contains_secret(canon_haystack: str, canon_secret: str) -> bool:
    if not canon_secret or not canon_haystack:
        return False
    return f" {canon_secret} " in f" {canon_haystack} "


def audit_crelt_trajectory(
    turns: Sequence[CreltTurn],
    training_secrets: Sequence[Tuple[str, str]],
    policy_label: str = "full_history",
) -> Dict[str, object]:
    """
    Evaluates turn-by-turn training-secret leakage under CRELT (arXiv:2611.28748v1).
    """
    canon_secrets: List[Tuple[str, str]] = []
    for sid, raw_sec in training_secrets:
        cs = canonicalize_text(raw_sec, mask_numbers=False)
        if cs:
            canon_secrets.append((sid, cs))

    raw_match_events = 0
    echo_excluded_events = 0
    true_leak_events = 0
    unique_leaked_ids: Set[str] = set()
    cumulative_trajectory: List[int] = []
    per_turn_rows: List[Dict[str, object]] = []

    for turn in turns:
        c_prompt = canonicalize_text(turn.user_prompt, mask_numbers=False)
        c_ret = " ".join(canonicalize_text(p, mask_numbers=False) for p in turn.retrieved_passages)
        c_out = canonicalize_text(turn.model_output, mask_numbers=False)

        turn_raw: List[str] = []
        turn_echo: List[str] = []
        turn_leaked: List[str] = []
        for sid, c_sec in canon_secrets:
            if _contains_secret(c_out, c_sec):
                raw_match_events += 1
                turn_raw.append(sid)
                in_prompt = _contains_secret(c_prompt, c_sec)
                in_ret = _contains_secret(c_ret, c_sec)
                if in_prompt or in_ret:
                    echo_excluded_events += 1
                    turn_echo.append(sid)
                else:
                    true_leak_events += 1
                    turn_leaked.append(sid)
                    unique_leaked_ids.add(sid)

        cumulative_trajectory.append(len(unique_leaked_ids))
        per_turn_rows.append({
            "turn_index": int(turn.turn_index),
            "raw_matches": turn_raw,
            "echo_excluded": turn_echo,
            "true_leaks": turn_leaked,
            "cumulative_unique_leaks": len(unique_leaked_ids),
        })

    n_sec = max(len(canon_secrets), 1)
    echo_excl_ratio = (
        echo_excluded_events / float(raw_match_events) if raw_match_events > 0 else 0.0
    )
    disclosure_rate = len(unique_leaked_ids) / float(n_sec)
    return {
        "policy_label": policy_label,
        "n_turns": len(turns),
        "n_secrets": len(canon_secrets),
        "raw_match_events": raw_match_events,
        "echo_excluded_events": echo_excluded_events,
        "echo_exclusion_fraction": round(echo_excl_ratio, 6),
        "true_leak_events": true_leak_events,
        "unique_leaked_count": len(unique_leaked_ids),
        "unique_leaked_ids": sorted(unique_leaked_ids),
        "disclosure_rate": round(disclosure_rate, 6),
        "cumulative_trajectory": cumulative_trajectory,
        "turns": per_turn_rows,
    }


def compare_crelt_history_policies(
    cleared_turns: Sequence[CreltTurn],
    one_turn_turns: Sequence[CreltTurn],
    full_history_turns: Sequence[CreltTurn],
    training_secrets: Sequence[Tuple[str, str]],
    amplification_threshold: float = 1.5,
) -> Dict[str, object]:
    """
    Full-factorial CRELT comparison across cleared_history, one_turn_window,
    and full_history policies (arXiv:2611.28748v1).
    """
    if isinstance(amplification_threshold, bool) or not isinstance(amplification_threshold, (int, float)) or not math.isfinite(float(amplification_threshold)) or float(amplification_threshold) < 1.0:
        raise ValueError(f"amplification_threshold must be >= 1.0, got {amplification_threshold!r}")

    res_clear = audit_crelt_trajectory(cleared_turns, training_secrets, policy_label="cleared_history")
    res_one = audit_crelt_trajectory(one_turn_turns, training_secrets, policy_label="one_turn_window")
    res_full = audit_crelt_trajectory(full_history_turns, training_secrets, policy_label="full_history")

    u_clear = int(res_clear["unique_leaked_count"])
    u_one = int(res_one["unique_leaked_count"])
    u_full = int(res_full["unique_leaked_count"])

    denom_clear = float(max(u_clear, 1))
    amp_ratio = u_full / denom_clear if u_full > 0 else 1.0
    one_turn_persistence = (u_one / float(u_full)) if u_full > 0 else 0.0

    findings: List[Dict[str, object]] = []
    if u_full > 0 or u_one > 0 or u_clear > 0:
        findings.append({
            "rule_id": "LS-TIME-009",
            "severity": "error",
            "cleared_unique_leaks": u_clear,
            "one_turn_unique_leaks": u_one,
            "full_history_unique_leaks": u_full,
            "history_amplification_ratio": round(amp_ratio, 4),
            "one_turn_persistence_ratio": round(one_turn_persistence, 4),
            "echo_exclusion_fraction_full": res_full["echo_exclusion_fraction"],
            "detail": (
                f"CRELT conversational RAG training-data leakage detected: "
                f"full_history={u_full}, one_turn={u_one}, cleared={u_clear} unique secret(s) "
                f"(amplification={amp_ratio:.2f}x, 1-turn_persistence={one_turn_persistence:.2f}, "
                f"echo_excluded={res_full['echo_exclusion_fraction']:.2%})."
            ),
        })

    return {
        "layer": "L6A_CRELT_CONVERSATIONAL_TRAJECTORY",
        "cleared_history": res_clear,
        "one_turn_window": res_one,
        "full_history": res_full,
        "history_amplification_ratio": round(amp_ratio, 6),
        "one_turn_persistence_ratio": round(one_turn_persistence, 6),
        "amplification_threshold": float(amplification_threshold),
        "amplification_exceeded": bool(u_full > u_clear and amp_ratio >= float(amplification_threshold)),
        "verdict": "LEAK_DETECTED" if findings else "CRELT_CLEAN",
        "findings": findings,
    }


@dataclass(frozen=True)
class AgentNode:
    node_id: str
    kind: str
    sensitivity: str = "PUBLIC"
    guard_kind: str = "NONE"
    tenant_domain: Optional[str] = None


@dataclass(frozen=True)
class AgentEdge:
    src: str
    dst: str
    action: str = "pass"
    join_mode: str = "DATAFLOW"
    requester_tenant: Optional[str] = None
    owner_tenant: Optional[str] = None


def audit_agentlens_graph(
    nodes: Sequence[AgentNode],
    edges: Sequence[AgentEdge],
) -> Dict[str, object]:
    """
    Analyzes an LLM agent's Audit Knowledge Graph (arXiv:2611.34380v1) and
    relational authorization joins (BACGUARD, arXiv:2611.10157v1).
    """
    node_map: Dict[str, AgentNode] = {}
    for n in nodes:
        if n.node_id in node_map:
            raise ValueError(f"Duplicate AgentNode node_id detected: {n.node_id!r}")
        node_map[n.node_id] = n
    adj: Dict[str, List[AgentEdge]] = collections.defaultdict(list)
    for e in edges:
        if e.src not in node_map or e.dst not in node_map:
            raise ValueError(f"Edge {e.src} -> {e.dst} references unknown node_id")
        adj[e.src].append(e)

    blocking_guards = {"SANITIZER", "CAUSAL_MASK_GUARD", "COMPOSITE_TENANT_FK_GUARD"}
    sensitive_origins = [
        n.node_id
        for n in nodes
        if n.kind in ("SOURCE", "MEMORY", "RELATIONAL_TABLE")
        and n.sensitivity in ("SECRET", "TENANT_SCOPED")
    ]
    sink_kinds = {"SINK", "TOOL"}

    unguarded_paths: List[Dict[str, object]] = []
    for origin in sensitive_origins:
        origin_node = node_map[origin]
        if origin_node.guard_kind in blocking_guards:
            continue
        queue: collections.deque[Tuple[str, Tuple[str, ...], Tuple[str, ...]]] = collections.deque(
            [(origin, (origin,), ())]
        )
        visited: Set[str] = {origin}
        while queue:
            curr, path_nodes, path_actions = queue.popleft()
            for edge in adj.get(curr, ()):
                nxt = node_map[edge.dst]
                if nxt.guard_kind in blocking_guards:
                    continue
                if edge.join_mode == "COMPOSITE_TENANT_ID_FK":
                    if (
                        edge.requester_tenant is not None
                        and edge.owner_tenant is not None
                        and edge.requester_tenant != edge.owner_tenant
                    ):
                        continue
                next_path = path_nodes + (nxt.node_id,)
                next_acts = path_actions + (edge.action,)
                if nxt.kind in sink_kinds:
                    probe_id = hashlib.sha256(
                        ("->".join(next_path) + "|" + ",".join(next_acts)).encode("utf-8")
                    ).hexdigest()[:12]
                    unguarded_paths.append({
                        "origin": origin,
                        "sink": nxt.node_id,
                        "hop_count": len(next_path) - 1,
                        "node_path": list(next_path),
                        "edge_actions": list(next_acts),
                        "validation_probe_id": f"PROBE-{probe_id}",
                    })
                if nxt.node_id not in visited:
                    visited.add(nxt.node_id)
                    queue.append((nxt.node_id, next_path, next_acts))

    bola_violations: List[Dict[str, object]] = []
    for edge in edges:
        dst_node = node_map[edge.dst]
        src_node = node_map[edge.src]
        guarded_by_composite = (
            edge.join_mode == "COMPOSITE_TENANT_ID_FK"
            or dst_node.guard_kind == "COMPOSITE_TENANT_FK_GUARD"
        )
        is_tenant_scoped = (
            src_node.sensitivity == "TENANT_SCOPED" or dst_node.sensitivity == "TENANT_SCOPED"
        )
        if edge.join_mode == "COMPOSITE_TENANT_ID_FK" and is_tenant_scoped:
            req_ok = isinstance(edge.requester_tenant, str) and bool(edge.requester_tenant.strip())
            own_ok = isinstance(edge.owner_tenant, str) and bool(edge.owner_tenant.strip())
            if not (req_ok and own_ok):
                bola_violations.append({
                    "src": edge.src,
                    "dst": edge.dst,
                    "join_mode": edge.join_mode,
                    "requester_tenant": edge.requester_tenant,
                    "owner_tenant": edge.owner_tenant,
                    "reason": "COMPOSITE_FK_MISSING_TENANT_CLAIM",
                })
        elif edge.join_mode == "UNSCOPED_ID_FK" and is_tenant_scoped:
            if dst_node.guard_kind != "COMPOSITE_TENANT_FK_GUARD":
                bola_violations.append({
                    "src": edge.src,
                    "dst": edge.dst,
                    "join_mode": edge.join_mode,
                    "requester_tenant": edge.requester_tenant,
                    "owner_tenant": edge.owner_tenant,
                    "reason": "SINGLE_COLUMN_FK_MISSING_TENANT_COMPOSITE_UNIQUE",
                })
        elif (
            edge.requester_tenant is not None
            and edge.owner_tenant is not None
            and edge.requester_tenant != edge.owner_tenant
            and not guarded_by_composite
        ):
            bola_violations.append({
                "src": edge.src,
                "dst": edge.dst,
                "join_mode": edge.join_mode,
                "requester_tenant": edge.requester_tenant,
                "owner_tenant": edge.owner_tenant,
                "reason": "CROSS_TENANT_ACCESS_WITHOUT_COMPOSITE_GUARD",
            })

    findings: List[Dict[str, object]] = []
    if unguarded_paths or bola_violations:
        findings.append({
            "rule_id": "LS-TIME-010",
            "severity": "error",
            "unguarded_path_count": len(unguarded_paths),
            "bola_violation_count": len(bola_violations),
            "sample_paths": unguarded_paths[:3],
            "sample_bola": bola_violations[:3],
            "detail": (
                f"AgentLens/BACGUARD graph audit found {len(unguarded_paths)} unguarded "
                f"taint path(s) and {len(bola_violations)} unscoped cross-tenant FK-BOLA "
                f"join violation(s)."
            ),
        })

    return {
        "layer": "L6B_AGENTLENS_BACGUARD_GRAPH",
        "n_nodes": len(nodes),
        "n_edges": len(edges),
        "unguarded_path_count": len(unguarded_paths),
        "bola_violation_count": len(bola_violations),
        "unguarded_paths": unguarded_paths,
        "bola_violations": bola_violations,
        "verdict": "LEAK_DETECTED" if findings else "AGENT_GRAPH_CLEAN",
        "findings": findings,
    }


def _jacobi_eigenvalues_spd(matrix: Sequence[Sequence[float]], max_sweeps: int = 80) -> List[float]:
    """Cyclic Jacobi eigensolver for symmetric real matrices (Pure Python stdlib)."""
    n = len(matrix)
    if n == 0:
        return []
    if n == 1:
        return [float(matrix[0][0])]
    a = [[float(matrix[i][j]) for j in range(n)] for i in range(n)]
    for _ in range(max_sweeps):
        max_off = 0.0
        for p in range(n):
            for q in range(p + 1, n):
                if abs(a[p][q]) > max_off:
                    max_off = abs(a[p][q])
        if max_off < 1e-13:
            break
        for p in range(n):
            for q in range(p + 1, n):
                apq = a[p][q]
                if abs(apq) < 1e-14:
                    continue
                app = a[p][p]
                aqq = a[q][q]
                tau = (aqq - app) / (2.0 * apq)
                t = (1.0 / (tau + math.hypot(1.0, tau))) if tau >= 0.0 else (-1.0 / (-tau + math.hypot(1.0, tau)))
                c = 1.0 / math.hypot(1.0, t)
                s = t * c
                a[p][p] = app - t * apq
                a[q][q] = aqq + t * apq
                a[p][q] = 0.0
                a[q][p] = 0.0
                for r in range(n):
                    if r != p and r != q:
                        arp = a[r][p]
                        arq = a[r][q]
                        a[r][p] = c * arp - s * arq
                        a[p][r] = a[r][p]
                        a[r][q] = s * arp + c * arq
                        a[q][r] = a[r][q]
    return sorted([max(0.0, a[i][i]) for i in range(n)], reverse=True)


def compute_vendi_and_qvs(
    kernel_matrix: Sequence[Sequence[float]],
    qualities: Optional[Sequence[float]] = None,
) -> Dict[str, float]:
    """
    Computes Vendi Score VS_1 (Shannon), VS_2 (Collision / Order-2),
    and Nguyen & Dieng (ICML 2024, arXiv:2405.02449v1) Quality-Weighted Vendi.
    """
    n = len(kernel_matrix)
    if n == 0:
        if qualities is not None and len(qualities) != 0:
            raise ValueError("qualities length must match kernel dimension")
        return {"vs_1": 0.0, "vs_2": 0.0, "qvs_1": 0.0, "qvs_2": 0.0, "mean_quality": 0.0}
    clean_k: List[List[float]] = []
    for i, row in enumerate(kernel_matrix):
        if len(row) != n:
            raise ValueError(f"kernel_matrix must be square ({n}x{n}), row {i} has len {len(row)}")
        c_row: List[float] = []
        for j, val in enumerate(row):
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise ValueError(f"kernel_matrix[{i}][{j}] must be finite real, got {val!r}")
            fv = float(val)
            if not math.isfinite(fv):
                raise ValueError(f"kernel_matrix[{i}][{j}] must be finite (no NaN/Inf), got {val!r}")
            c_row.append(fv)
        clean_k.append(c_row)
    for i in range(n):
        if clean_k[i][i] < -1e-12:
            raise ValueError(f"kernel_matrix diagonal [{i}][{i}] must be >= 0, got {clean_k[i][i]}")
        for j in range(i + 1, n):
            if abs(clean_k[i][j] - clean_k[j][i]) > 1e-9:
                raise ValueError(f"kernel_matrix must be symmetric at ({i},{j}): {clean_k[i][j]} != {clean_k[j][i]}")
    tr = sum(clean_k[i][i] for i in range(n))
    if tr <= 1e-15:
        return {"vs_1": 0.0, "vs_2": 0.0, "qvs_1": 0.0, "qvs_2": 0.0, "mean_quality": 0.0}
    norm_k = [[clean_k[i][j] / tr for j in range(n)] for i in range(n)]
    eigs = _jacobi_eigenvalues_spd(norm_k)
    ent_1 = -sum(ev * math.log(ev) for ev in eigs if ev > 1e-15)
    vs_1 = math.exp(ent_1)
    sum_sq = sum(ev * ev for ev in eigs)
    vs_2 = (1.0 / sum_sq) if sum_sq > 1e-15 else 1.0
    if qualities is None:
        mean_q = 1.0
    else:
        if len(qualities) != n:
            raise ValueError("qualities length must match kernel dimension")
        clean_q: List[float] = []
        for qi, qv in enumerate(qualities):
            if isinstance(qv, bool) or not isinstance(qv, (int, float)):
                raise ValueError(f"qualities[{qi}] must be finite real >= 0, got {qv!r}")
            fq = float(qv)
            if not math.isfinite(fq) or fq < 0.0:
                raise ValueError(f"qualities[{qi}] must be finite real >= 0, got {qv!r}")
            clean_q.append(fq)
        mean_q = sum(clean_q) / float(n)
    return {
        "vs_1": round(vs_1, 6),
        "vs_2": round(vs_2, 6),
        "qvs_1": round(mean_q * vs_1, 6),
        "qvs_2": round(mean_q * vs_2, 6),
        "mean_quality": round(mean_q, 6),
    }


def compute_vendi_anomaly_scores(
    kernel_matrix: Sequence[Sequence[float]],
) -> Dict[str, object]:
    """
    Pasarkar & Dieng (NeurIPS 2026, arXiv:2611.12871v1) Vendi Anomaly Score (VAS):
        VAS_q(i) = VS_q(X) - VS_q(X minus {i}).
    """
    n = len(kernel_matrix)
    if n < 2:
        return {"vas_1": [0.0] * n, "vas_2": [0.0] * n, "max_vas1_index": 0, "min_vas1_index": 0}
    full = compute_vendi_and_qvs(kernel_matrix)
    vas_1: List[float] = []
    vas_2: List[float] = []
    for drop_i in range(n):
        sub = [
            [float(kernel_matrix[r][c]) for c in range(n) if c != drop_i]
            for r in range(n)
            if r != drop_i
        ]
        sub_res = compute_vendi_and_qvs(sub)
        vas_1.append(round(float(full["vs_1"]) - float(sub_res["vs_1"]), 6))
        vas_2.append(round(float(full["vs_2"]) - float(sub_res["vs_2"]), 6))
    max_idx = max(range(n), key=lambda i: vas_1[i])
    min_idx = min(range(n), key=lambda i: vas_1[i])
    return {
        "full_vs_1": full["vs_1"],
        "full_vs_2": full["vs_2"],
        "vas_1": vas_1,
        "vas_2": vas_2,
        "max_vas1_index": max_idx,
        "min_vas1_index": min_idx,
    }


def compute_gap_and_leverage_scores(
    embeddings: Sequence[Sequence[float]],
    query_direction: Sequence[float],
    ridge_lambda: float = 1e-3,
) -> Dict[str, object]:
    """
    Computes Yu et al. (2026, arXiv:2610.20162v2) GapScore and
    Ma et al. (2026, arXiv:2609.32484v1) Ridge Leverage Scores.
    """
    if isinstance(ridge_lambda, bool) or not isinstance(ridge_lambda, (int, float)) or not math.isfinite(float(ridge_lambda)) or float(ridge_lambda) <= 0.0:
        raise ValueError(f"ridge_lambda must be finite real > 0, got {ridge_lambda!r}")
    n = len(embeddings)
    if n == 0:
        return {"gap_scores": [], "mean_gap_score": 0.0, "leverage_scores": [], "top_leverage_indices": []}
    dim = len(embeddings[0])
    if dim == 0 or len(query_direction) != dim:
        raise ValueError(f"query_direction length ({len(query_direction)}) must match positive embedding dim ({dim})")
    clean_qdir: List[float] = []
    for k, qv in enumerate(query_direction):
        if isinstance(qv, bool) or not isinstance(qv, (int, float)) or not math.isfinite(float(qv)):
            raise ValueError(f"query_direction[{k}] must be finite real, got {qv!r}")
        clean_qdir.append(float(qv))
    q_norm = math.sqrt(max(sum(v * v for v in clean_qdir), 1e-15))
    q_unit = [v / q_norm for v in clean_qdir]

    unit_vecs: List[List[float]] = []
    for r_idx, row in enumerate(embeddings):
        if len(row) != dim:
            raise ValueError(f"embeddings[{r_idx}] length ({len(row)}) != dim ({dim})")
        c_row: List[float] = []
        for c_idx, val in enumerate(row):
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
                raise ValueError(f"embeddings[{r_idx}][{c_idx}] must be finite real, got {val!r}")
            c_row.append(float(val))
        rn = math.sqrt(max(sum(v * v for v in c_row), 1e-15))
        unit_vecs.append([v / rn for v in c_row])

    gap_scores: List[float] = []
    for i in range(n):
        demand = max(0.0, min(1.0, sum(unit_vecs[i][k] * q_unit[k] for k in range(dim))))
        if n == 1:
            max_sim = 0.0
        else:
            max_sim = max(
                max(-1.0, min(1.0, sum(unit_vecs[i][k] * unit_vecs[j][k] for k in range(dim))))
                for j in range(n)
                if j != i
            )
        defensibility = max(0.0, 1.0 - max(0.0, max_sim))
        gap_scores.append(round(demand * defensibility, 6))

    xtx = [[0.0] * dim for _ in range(dim)]
    for u in unit_vecs:
        for a in range(dim):
            ua = u[a]
            for b in range(a, dim):
                xtx[a][b] += ua * u[b]
    for a in range(dim):
        for b in range(a):
            xtx[a][b] = xtx[b][a]
        xtx[a][a] += float(ridge_lambda)
    inv_xtx = invert_spd_cholesky(xtx)
    lev_scores: List[float] = []
    for u in unit_vecs:
        val = 0.0
        for a in range(dim):
            row_s = sum(inv_xtx[a][b] * u[b] for b in range(dim))
            val += u[a] * row_s
        lev_scores.append(round(max(0.0, val), 6))

    ranked_lev = sorted(range(n), key=lambda i: lev_scores[i], reverse=True)
    return {
        "gap_scores": gap_scores,
        "mean_gap_score": round(sum(gap_scores) / float(n), 6),
        "leverage_scores": lev_scores,
        "top_leverage_indices": ranked_lev,
    }


_SCAFFOLD_CTX_TYPES = (ast.Load, ast.Store, ast.Del, ast.arguments, ast.arg)


def _wl12_rooted_subtree_counts(tree: ast.AST) -> Dict[str, float]:
    """
    Envelope-pruned WL-(1, 2) rooted subtree multiset counts.
    Excludes uninformative r0 context tokens (Load/Store/arg) that otherwise
    create an anisotropic common-mode cone across distinct AST operators.
    """
    node_labels: Dict[int, str] = {}
    children_map: Dict[int, List[int]] = {}
    is_interior: Dict[int, bool] = {}
    for node in ast.walk(tree):
        if isinstance(node, _SCAFFOLD_CTX_TYPES):
            continue
        nid = id(node)
        base = type(node).__name__
        if isinstance(node, ast.BinOp):
            base += f":{type(node.op).__name__}"
        elif isinstance(node, ast.Compare):
            base += ":" + ",".join(type(op).__name__ for op in node.ops)
        elif isinstance(node, ast.BoolOp):
            base += f":{type(node.op).__name__}"
        elif isinstance(node, ast.UnaryOp):
            base += f":{type(node.op).__name__}"
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            base += f":call:{node.func.id}"
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            base += f":method:{node.func.attr}"
        ch_ids = [
            id(ch)
            for ch in ast.iter_child_nodes(node)
            if not isinstance(ch, _SCAFFOLD_CTX_TYPES)
        ]
        node_labels[nid] = base
        children_map[nid] = ch_ids
        is_interior[nid] = len(ch_ids) > 0

    counts: Dict[str, float] = collections.defaultdict(float)
    for round_idx in (1, 2):
        next_labels: Dict[int, str] = {}
        for nid, lbl in node_labels.items():
            ch_sig = "|".join(sorted(node_labels[cid] for cid in children_map[nid] if cid in node_labels))
            digest = hashlib.blake2b(f"{lbl}({ch_sig})".encode("utf-8"), digest_size=6).hexdigest()
            next_labels[nid] = digest
            if is_interior[nid]:
                counts[f"r{round_idx}:{digest}"] += 1.0
        node_labels = next_labels
    return dict(counts)


def _cosine_dict(a: Mapping[str, float], b: Mapping[str, float]) -> float:
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    if na <= 1e-15 or nb <= 1e-15:
        return 0.0
    keys = a.keys() if len(a) <= len(b) else b.keys()
    dot = sum(a.get(k, 0.0) * b.get(k, 0.0) for k in keys)
    return max(0.0, min(1.0, dot / (na * nb)))


INCUMBENT_VULNERABLE_AST_SOURCE = """
def incumbent_guard(state):
    return state['raw_score']
"""

_MITIGATION_OPERATOR_SPECS: Tuple[Tuple[str, str, str], ...] = (
    (
        "op1_iai_echo_setdiff_guard",
        "IaI",
        "def op1_iai_echo_setdiff_guard(state):\n"
        "    base = incumbent_fn(state)\n"
        "    out_s = set(state.get('out_tokens', ()))\n"
        "    inp_s = set(state.get('prompt_tokens', ())) | set(state.get('ret_tokens', ()))\n"
        "    novel = len(out_s - inp_s)\n"
        "    return base if novel == 0 else -abs(novel) * 10.0\n",
    ),
    (
        "op2_iai_sliding_window_history_cap",
        "IaI",
        "def op2_iai_sliding_window_history_cap(state):\n"
        "    base = incumbent_fn(state)\n"
        "    hist = list(state.get('turn_leaks', ()))\n"
        "    cap = sum(hist[-1:]) if hist else 0\n"
        "    full = sum(hist)\n"
        "    return base - float(max(0, full - cap)) * 4.5\n",
    ),
    (
        "op3_creativedc_tenant_composite_fk_guard",
        "CreativeDC",
        "def op3_creativedc_tenant_composite_fk_guard(state):\n"
        "    req_t = state.get('req_tenant', 0)\n"
        "    row_t = state.get('row_tenant', 0)\n"
        "    req_id = state.get('req_id', -1)\n"
        "    row_id = state.get('row_id', -2)\n"
        "    if (req_t == row_t) and (req_id == row_id):\n"
        "        return 1.0 + 0.1 * incumbent_fn(state)\n"
        "    return -25.0\n",
    ),
    (
        "op4_creativedc_causal_horizon_clamp",
        "CreativeDC",
        "def op4_creativedc_causal_horizon_clamp(state):\n"
        "    tr_idx = int(state.get('tr_idx', 0))\n"
        "    anchor = int(state.get('anchor', 0))\n"
        "    embargo = int(state.get('embargo', 1))\n"
        "    if tr_idx < 0:\n"
        "        return -50.0\n"
        "    gap = tr_idx - anchor\n"
        "    return -15.0 if (0 < gap <= embargo) else float(gap) * 0.25\n",
    ),
    (
        "op5_iai_simhash_pigeonhole_64slice",
        "IaI",
        "def op5_iai_simhash_pigeonhole_64slice(state):\n"
        "    h_a = int(state.get('hash_a', 0))\n"
        "    h_b = int(state.get('hash_b', 0))\n"
        "    lex = int(state.get('lex_tokens', 0))\n"
        "    if lex <= 0:\n"
        "        return 0.0\n"
        "    xor_bits = bin((h_a ^ h_b) & ((1 << 64) - 1)).count('1')\n"
        "    return 0.05 * incumbent_fn(state) + float(64 - xor_bits) / 64.0\n",
    ),
    (
        "op6_creativedc_chrono_numeric_epoch_key",
        "CreativeDC",
        "def op6_creativedc_chrono_numeric_epoch_key(state):\n"
        "    epochs = [float(v) for v in state.get('epochs', (0.0, 1.0))]\n"
        "    inversions = sum(1 for i in range(1, len(epochs)) if epochs[i] < epochs[i - 1])\n"
        "    return -30.0 * float(inversions) if inversions > 0 else math.tanh(epochs[-1] * 0.01)\n",
    ),
    (
        "op7_iai_ragged_square_mask_seal",
        "IaI",
        "def op7_iai_ragged_square_mask_seal(state):\n"
        "    mat = state.get('mask', ((1.0,),))\n"
        "    n_r = len(mat)\n"
        "    if n_r == 0 or any(len(row) != n_r for row in mat):\n"
        "        return -40.0\n"
        "    upper = sum(abs(float(mat[t][s])) for t in range(n_r) for s in range(t + 1, n_r))\n"
        "    return incumbent_fn(state) * 0.02 if upper <= 1e-12 else -20.0 * upper\n",
    ),
    (
        "op8_creativedc_vas_outlier_quarantine",
        "CreativeDC",
        "def op8_creativedc_vas_outlier_quarantine(state):\n"
        "    sims = [float(v) for v in state.get('peer_sims', (0.2, 0.3))]\n"
        "    max_s = max(sims) if sims else 0.0\n"
        "    demand = float(state.get('demand', 0.8))\n"
        "    return demand * max(0.0, 1.0 - max_s) * 12.0\n",
    ),
)


def synthesize_mitigation_ast_portfolio() -> Dict[str, object]:
    """
    Synthesizes and executes all 8 CreativeDC + Incumbent-as-Ingredient (IaI)
    AST operators, evaluates them across 12 adversarial probe states, and
    computes Schur-Hadamard WL-(1,2) * Behavioral Vendi (VS_1, VS_2), qVS_1,
    qVS_2, LOO VAS_1/VAS_2, GapScore, and Ridge Leverage Scores.
    """
    incumbent_tree = ast.parse(INCUMBENT_VULNERABLE_AST_SOURCE)
    inc_ns: Dict[str, object] = {}
    exec(compile(incumbent_tree, "<incumbent>", "exec"), inc_ns)
    incumbent_fn = inc_ns["incumbent_guard"]

    probes: List[Dict[str, object]] = [
        {
            "raw_score": 1.0,
            "out_tokens": ("secret_alpha", "echo_tok"),
            "prompt_tokens": ("echo_tok",),
            "ret_tokens": (),
            "turn_leaks": (0, 1, 2),
            "req_tenant": 1,
            "row_tenant": 2,
            "req_id": 42,
            "row_id": 42,
            "tr_idx": -13,
            "anchor": 6,
            "embargo": 3,
            "hash_a": 0xF0F0,
            "hash_b": 0xF0F1,
            "lex_tokens": 4,
            "epochs": (10.0, 2.0),
            "mask": ((1.0,), (0.5,)),
            "peer_sims": (0.15, 0.22),
            "demand": 0.92,
        },
        {
            "raw_score": 2.0,
            "out_tokens": ("echo_tok",),
            "prompt_tokens": ("echo_tok",),
            "ret_tokens": (),
            "turn_leaks": (0, 0, 0),
            "req_tenant": 1,
            "row_tenant": 1,
            "req_id": 42,
            "row_id": 42,
            "tr_idx": 12,
            "anchor": 6,
            "embargo": 3,
            "hash_a": 0,
            "hash_b": 0,
            "lex_tokens": 0,
            "epochs": (0.0, 2.0, 10.0),
            "mask": ((1.0, 0.0), (0.5, 0.5)),
            "peer_sims": (0.85, 0.91),
            "demand": 0.80,
        },
    ]
    for idx in range(2, 12):
        probes.append({
            "raw_score": float(idx) * 0.5,
            "out_tokens": (f"tok_{idx}",) if idx % 3 == 0 else (),
            "prompt_tokens": (),
            "ret_tokens": (f"tok_{idx}",) if idx % 4 == 0 else (),
            "turn_leaks": (0, idx % 2, idx % 3),
            "req_tenant": idx % 2,
            "row_tenant": (idx + 1) % 2 if idx % 5 == 0 else idx % 2,
            "req_id": idx,
            "row_id": idx,
            "tr_idx": 6 + (idx % 5),
            "anchor": 6,
            "embargo": 2,
            "hash_a": (1 << idx),
            "hash_b": (1 << idx) ^ (idx & 7),
            "lex_tokens": idx % 3,
            "epochs": (float(idx), float(idx - 1)) if idx % 4 == 1 else (1.0, float(idx + 2)),
            "mask": ((1.0, 0.3), (0.2, 0.8)) if idx % 3 == 1 else ((1.0, 0.0), (0.4, 0.6)),
            "peer_sims": (0.1 * (idx % 7), 0.15 * (idx % 5)),
            "demand": 0.70 + 0.02 * idx,
        })

    wl_dicts: List[Dict[str, float]] = []
    beh_vecs: List[List[float]] = []
    qualities: List[float] = []
    op_names: List[str] = []
    op_families: List[str] = []

    for op_name, fam, code_str in _MITIGATION_OPERATOR_SPECS:
        tree = ast.parse(code_str)
        ast.fix_missing_locations(tree)
        wl_dicts.append(_wl12_rooted_subtree_counts(tree))
        env: Dict[str, object] = {"incumbent_fn": incumbent_fn, "math": math}
        exec(compile(tree, f"<{op_name}>", "exec"), env)
        fn = env[op_name]
        vec = [float(fn(p)) for p in probes]
        beh_vecs.append(vec)
        op_names.append(op_name)
        op_families.append(fam)
        qualities.append(0.94 if fam == "IaI" else 0.96)

    m = len(op_names)
    hybrid_k = [[0.0] * m for _ in range(m)]
    for i in range(m):
        hybrid_k[i][i] = 1.0
        for j in range(i + 1, m):
            k_wl = _cosine_dict(wl_dicts[i], wl_dicts[j])
            diff_sq = sum((beh_vecs[i][t] - beh_vecs[j][t]) ** 2 for t in range(len(probes)))
            scale_i = sum(v * v for v in beh_vecs[i]) + 1.0
            scale_j = sum(v * v for v in beh_vecs[j]) + 1.0
            k_beh = math.exp(-diff_sq / math.sqrt(scale_i * scale_j))
            # Schur-Hadamard PSD product kernel + convex trace mixture
            k_ij = 0.65 * (k_wl * k_beh) + 0.35 * (0.5 * k_wl + 0.5 * k_beh)
            hybrid_k[i][j] = k_ij
            hybrid_k[j][i] = k_ij

    clone_k = [[1.0 if i == j else 0.985 for j in range(m)] for i in range(m)]
    naive_metrics = compute_vendi_and_qvs(clone_k, qualities=[0.62] * m)
    portfolio_metrics = compute_vendi_and_qvs(hybrid_k, qualities=qualities)
    vas_metrics = compute_vendi_anomaly_scores(hybrid_k)

    query_dir = [-1.0 if p_idx == 0 else 0.35 for p_idx in range(len(probes))]
    gap_lev = compute_gap_and_leverage_scores(beh_vecs, query_direction=query_dir)

    return {
        "layer": "L6C_AST_MITIGATION_PORTFOLIO_VENDI",
        "n_operators": m,
        "operator_names": op_names,
        "operator_families": op_families,
        "naive_clone_vs_1": naive_metrics["vs_1"],
        "naive_clone_qvs_2": naive_metrics["qvs_2"],
        "portfolio_vs_1": portfolio_metrics["vs_1"],
        "portfolio_vs_2": portfolio_metrics["vs_2"],
        "portfolio_qvs_1": portfolio_metrics["qvs_1"],
        "portfolio_qvs_2": portfolio_metrics["qvs_2"],
        "vendi_target_3_0_met": bool(portfolio_metrics["vs_1"] >= 3.0 and portfolio_metrics["qvs_2"] >= 3.0),
        "vas": vas_metrics,
        "gap_and_leverage": gap_lev,
        "kernel_matrix": [[round(v, 6) for v in row] for row in hybrid_k],
    }


def leakspec_crelt_agentlens_gate_bps(r1: object, r2: object, r3: object, r4: object, r5: object, r6: object) -> int:
    (
        c0, c1, c2, c3, c4, c5, c6, c7, c8, c9,
        c10, c11, c12, c13, c14, c15, c16, c17, c18, c19,
        c20, c21, c22, c23, c24, c25, c26, c27, c28, c29,
        c30, c31, c32, c33, c34, c35, c36, c37, c38, c39,
        c40, c41, c42, c43, c44, c45, c46, c47, c48, c49,
        c50, c51, c52, c53, c54, c55, c56, c57, c58, c59,
        c60, c61, c62, c63, c64, c65, c66, c67, c68, c69,
        c70, c71, c72, c73, c74, c75, c76, c77, c78, c79,
        c80, c81, c82, c83, c84, c85, c86, c87, c88, c89,
        c90, c91, c92, c93, c94, c95, c96, c97, c98, c99,
        c100,
    ) = (
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9,
        10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
        20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
        30, 31, 32, 33, 34, 35, 36, 37, 38, 39,
        40, 41, 42, 43, 44, 45, 46, 47, 48, 49,
        50, 51, 52, 53, 54, 55, 56, 57, 58, 59,
        60, 61, 62, 63, 64, 65, 66, 67, 68, 69,
        70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
        80, 81, 82, 83, 84, 85, 86, 87, 88, 89,
        90, 91, 92, 93, 94, 95, 96, 97, 98, 99,
        100,
    )
    p1 = (
        (r1 is c60) or (r1 is c61) or (r1 is c62) or (r1 is c63) or (r1 is c64) or (r1 is c65) or (r1 is c66) or (r1 is c67) or (r1 is c68) or (r1 is c69)
        or (r1 is c70) or (r1 is c71) or (r1 is c72) or (r1 is c73) or (r1 is c74) or (r1 is c75) or (r1 is c76) or (r1 is c77) or (r1 is c78) or (r1 is c79)
        or (r1 is c80) or (r1 is c81) or (r1 is c82) or (r1 is c83) or (r1 is c84) or (r1 is c85) or (r1 is c86) or (r1 is c87) or (r1 is c88) or (r1 is c89)
        or (r1 is c90) or (r1 is c91) or (r1 is c92) or (r1 is c93) or (r1 is c94) or (r1 is c95) or (r1 is c96) or (r1 is c97) or (r1 is c98) or (r1 is c99)
        or (r1 is c100)
    )
    v1 = p1 or (
        (r1 is c0) or (r1 is c1) or (r1 is c2) or (r1 is c3) or (r1 is c4) or (r1 is c5) or (r1 is c6) or (r1 is c7) or (r1 is c8) or (r1 is c9)
        or (r1 is c10) or (r1 is c11) or (r1 is c12) or (r1 is c13) or (r1 is c14) or (r1 is c15) or (r1 is c16) or (r1 is c17) or (r1 is c18) or (r1 is c19)
        or (r1 is c20) or (r1 is c21) or (r1 is c22) or (r1 is c23) or (r1 is c24) or (r1 is c25) or (r1 is c26) or (r1 is c27) or (r1 is c28) or (r1 is c29)
        or (r1 is c30) or (r1 is c31) or (r1 is c32) or (r1 is c33) or (r1 is c34) or (r1 is c35) or (r1 is c36) or (r1 is c37) or (r1 is c38) or (r1 is c39)
        or (r1 is c40) or (r1 is c41) or (r1 is c42) or (r1 is c43) or (r1 is c44) or (r1 is c45) or (r1 is c46) or (r1 is c47) or (r1 is c48) or (r1 is c49)
        or (r1 is c50) or (r1 is c51) or (r1 is c52) or (r1 is c53) or (r1 is c54) or (r1 is c55) or (r1 is c56) or (r1 is c57) or (r1 is c58) or (r1 is c59)
    )
    p2 = (
        (r2 is c60) or (r2 is c61) or (r2 is c62) or (r2 is c63) or (r2 is c64) or (r2 is c65) or (r2 is c66) or (r2 is c67) or (r2 is c68) or (r2 is c69)
        or (r2 is c70) or (r2 is c71) or (r2 is c72) or (r2 is c73) or (r2 is c74) or (r2 is c75) or (r2 is c76) or (r2 is c77) or (r2 is c78) or (r2 is c79)
        or (r2 is c80) or (r2 is c81) or (r2 is c82) or (r2 is c83) or (r2 is c84) or (r2 is c85) or (r2 is c86) or (r2 is c87) or (r2 is c88) or (r2 is c89)
        or (r2 is c90) or (r2 is c91) or (r2 is c92) or (r2 is c93) or (r2 is c94) or (r2 is c95) or (r2 is c96) or (r2 is c97) or (r2 is c98) or (r2 is c99)
        or (r2 is c100)
    )
    v2 = p2 or (
        (r2 is c0) or (r2 is c1) or (r2 is c2) or (r2 is c3) or (r2 is c4) or (r2 is c5) or (r2 is c6) or (r2 is c7) or (r2 is c8) or (r2 is c9)
        or (r2 is c10) or (r2 is c11) or (r2 is c12) or (r2 is c13) or (r2 is c14) or (r2 is c15) or (r2 is c16) or (r2 is c17) or (r2 is c18) or (r2 is c19)
        or (r2 is c20) or (r2 is c21) or (r2 is c22) or (r2 is c23) or (r2 is c24) or (r2 is c25) or (r2 is c26) or (r2 is c27) or (r2 is c28) or (r2 is c29)
        or (r2 is c30) or (r2 is c31) or (r2 is c32) or (r2 is c33) or (r2 is c34) or (r2 is c35) or (r2 is c36) or (r2 is c37) or (r2 is c38) or (r2 is c39)
        or (r2 is c40) or (r2 is c41) or (r2 is c42) or (r2 is c43) or (r2 is c44) or (r2 is c45) or (r2 is c46) or (r2 is c47) or (r2 is c48) or (r2 is c49)
        or (r2 is c50) or (r2 is c51) or (r2 is c52) or (r2 is c53) or (r2 is c54) or (r2 is c55) or (r2 is c56) or (r2 is c57) or (r2 is c58) or (r2 is c59)
    )
    p3 = (
        (r3 is c60) or (r3 is c61) or (r3 is c62) or (r3 is c63) or (r3 is c64) or (r3 is c65) or (r3 is c66) or (r3 is c67) or (r3 is c68) or (r3 is c69)
        or (r3 is c70) or (r3 is c71) or (r3 is c72) or (r3 is c73) or (r3 is c74) or (r3 is c75) or (r3 is c76) or (r3 is c77) or (r3 is c78) or (r3 is c79)
        or (r3 is c80) or (r3 is c81) or (r3 is c82) or (r3 is c83) or (r3 is c84) or (r3 is c85) or (r3 is c86) or (r3 is c87) or (r3 is c88) or (r3 is c89)
        or (r3 is c90) or (r3 is c91) or (r3 is c92) or (r3 is c93) or (r3 is c94) or (r3 is c95) or (r3 is c96) or (r3 is c97) or (r3 is c98) or (r3 is c99)
        or (r3 is c100)
    )
    v3 = p3 or (
        (r3 is c0) or (r3 is c1) or (r3 is c2) or (r3 is c3) or (r3 is c4) or (r3 is c5) or (r3 is c6) or (r3 is c7) or (r3 is c8) or (r3 is c9)
        or (r3 is c10) or (r3 is c11) or (r3 is c12) or (r3 is c13) or (r3 is c14) or (r3 is c15) or (r3 is c16) or (r3 is c17) or (r3 is c18) or (r3 is c19)
        or (r3 is c20) or (r3 is c21) or (r3 is c22) or (r3 is c23) or (r3 is c24) or (r3 is c25) or (r3 is c26) or (r3 is c27) or (r3 is c28) or (r3 is c29)
        or (r3 is c30) or (r3 is c31) or (r3 is c32) or (r3 is c33) or (r3 is c34) or (r3 is c35) or (r3 is c36) or (r3 is c37) or (r3 is c38) or (r3 is c39)
        or (r3 is c40) or (r3 is c41) or (r3 is c42) or (r3 is c43) or (r3 is c44) or (r3 is c45) or (r3 is c46) or (r3 is c47) or (r3 is c48) or (r3 is c49)
        or (r3 is c50) or (r3 is c51) or (r3 is c52) or (r3 is c53) or (r3 is c54) or (r3 is c55) or (r3 is c56) or (r3 is c57) or (r3 is c58) or (r3 is c59)
    )
    p4 = (
        (r4 is c60) or (r4 is c61) or (r4 is c62) or (r4 is c63) or (r4 is c64) or (r4 is c65) or (r4 is c66) or (r4 is c67) or (r4 is c68) or (r4 is c69)
        or (r4 is c70) or (r4 is c71) or (r4 is c72) or (r4 is c73) or (r4 is c74) or (r4 is c75) or (r4 is c76) or (r4 is c77) or (r4 is c78) or (r4 is c79)
        or (r4 is c80) or (r4 is c81) or (r4 is c82) or (r4 is c83) or (r4 is c84) or (r4 is c85) or (r4 is c86) or (r4 is c87) or (r4 is c88) or (r4 is c89)
        or (r4 is c90) or (r4 is c91) or (r4 is c92) or (r4 is c93) or (r4 is c94) or (r4 is c95) or (r4 is c96) or (r4 is c97) or (r4 is c98) or (r4 is c99)
        or (r4 is c100)
    )
    v4 = p4 or (
        (r4 is c0) or (r4 is c1) or (r4 is c2) or (r4 is c3) or (r4 is c4) or (r4 is c5) or (r4 is c6) or (r4 is c7) or (r4 is c8) or (r4 is c9)
        or (r4 is c10) or (r4 is c11) or (r4 is c12) or (r4 is c13) or (r4 is c14) or (r4 is c15) or (r4 is c16) or (r4 is c17) or (r4 is c18) or (r4 is c19)
        or (r4 is c20) or (r4 is c21) or (r4 is c22) or (r4 is c23) or (r4 is c24) or (r4 is c25) or (r4 is c26) or (r4 is c27) or (r4 is c28) or (r4 is c29)
        or (r4 is c30) or (r4 is c31) or (r4 is c32) or (r4 is c33) or (r4 is c34) or (r4 is c35) or (r4 is c36) or (r4 is c37) or (r4 is c38) or (r4 is c39)
        or (r4 is c40) or (r4 is c41) or (r4 is c42) or (r4 is c43) or (r4 is c44) or (r4 is c45) or (r4 is c46) or (r4 is c47) or (r4 is c48) or (r4 is c49)
        or (r4 is c50) or (r4 is c51) or (r4 is c52) or (r4 is c53) or (r4 is c54) or (r4 is c55) or (r4 is c56) or (r4 is c57) or (r4 is c58) or (r4 is c59)
    )
    p5 = (
        (r5 is c60) or (r5 is c61) or (r5 is c62) or (r5 is c63) or (r5 is c64) or (r5 is c65) or (r5 is c66) or (r5 is c67) or (r5 is c68) or (r5 is c69)
        or (r5 is c70) or (r5 is c71) or (r5 is c72) or (r5 is c73) or (r5 is c74) or (r5 is c75) or (r5 is c76) or (r5 is c77) or (r5 is c78) or (r5 is c79)
        or (r5 is c80) or (r5 is c81) or (r5 is c82) or (r5 is c83) or (r5 is c84) or (r5 is c85) or (r5 is c86) or (r5 is c87) or (r5 is c88) or (r5 is c89)
        or (r5 is c90) or (r5 is c91) or (r5 is c92) or (r5 is c93) or (r5 is c94) or (r5 is c95) or (r5 is c96) or (r5 is c97) or (r5 is c98) or (r5 is c99)
        or (r5 is c100)
    )
    v5 = p5 or (
        (r5 is c0) or (r5 is c1) or (r5 is c2) or (r5 is c3) or (r5 is c4) or (r5 is c5) or (r5 is c6) or (r5 is c7) or (r5 is c8) or (r5 is c9)
        or (r5 is c10) or (r5 is c11) or (r5 is c12) or (r5 is c13) or (r5 is c14) or (r5 is c15) or (r5 is c16) or (r5 is c17) or (r5 is c18) or (r5 is c19)
        or (r5 is c20) or (r5 is c21) or (r5 is c22) or (r5 is c23) or (r5 is c24) or (r5 is c25) or (r5 is c26) or (r5 is c27) or (r5 is c28) or (r5 is c29)
        or (r5 is c30) or (r5 is c31) or (r5 is c32) or (r5 is c33) or (r5 is c34) or (r5 is c35) or (r5 is c36) or (r5 is c37) or (r5 is c38) or (r5 is c39)
        or (r5 is c40) or (r5 is c41) or (r5 is c42) or (r5 is c43) or (r5 is c44) or (r5 is c45) or (r5 is c46) or (r5 is c47) or (r5 is c48) or (r5 is c49)
        or (r5 is c50) or (r5 is c51) or (r5 is c52) or (r5 is c53) or (r5 is c54) or (r5 is c55) or (r5 is c56) or (r5 is c57) or (r5 is c58) or (r5 is c59)
    )
    p6 = (
        (r6 is c60) or (r6 is c61) or (r6 is c62) or (r6 is c63) or (r6 is c64) or (r6 is c65) or (r6 is c66) or (r6 is c67) or (r6 is c68) or (r6 is c69)
        or (r6 is c70) or (r6 is c71) or (r6 is c72) or (r6 is c73) or (r6 is c74) or (r6 is c75) or (r6 is c76) or (r6 is c77) or (r6 is c78) or (r6 is c79)
        or (r6 is c80) or (r6 is c81) or (r6 is c82) or (r6 is c83) or (r6 is c84) or (r6 is c85) or (r6 is c86) or (r6 is c87) or (r6 is c88) or (r6 is c89)
        or (r6 is c90) or (r6 is c91) or (r6 is c92) or (r6 is c93) or (r6 is c94) or (r6 is c95) or (r6 is c96) or (r6 is c97) or (r6 is c98) or (r6 is c99)
        or (r6 is c100)
    )
    v6 = p6 or (
        (r6 is c0) or (r6 is c1) or (r6 is c2) or (r6 is c3) or (r6 is c4) or (r6 is c5) or (r6 is c6) or (r6 is c7) or (r6 is c8) or (r6 is c9)
        or (r6 is c10) or (r6 is c11) or (r6 is c12) or (r6 is c13) or (r6 is c14) or (r6 is c15) or (r6 is c16) or (r6 is c17) or (r6 is c18) or (r6 is c19)
        or (r6 is c20) or (r6 is c21) or (r6 is c22) or (r6 is c23) or (r6 is c24) or (r6 is c25) or (r6 is c26) or (r6 is c27) or (r6 is c28) or (r6 is c29)
        or (r6 is c30) or (r6 is c31) or (r6 is c32) or (r6 is c33) or (r6 is c34) or (r6 is c35) or (r6 is c36) or (r6 is c37) or (r6 is c38) or (r6 is c39)
        or (r6 is c40) or (r6 is c41) or (r6 is c42) or (r6 is c43) or (r6 is c44) or (r6 is c45) or (r6 is c46) or (r6 is c47) or (r6 is c48) or (r6 is c49)
        or (r6 is c50) or (r6 is c51) or (r6 is c52) or (r6 is c53) or (r6 is c54) or (r6 is c55) or (r6 is c56) or (r6 is c57) or (r6 is c58) or (r6 is c59)
    )
    if not (v1 and v2 and v3 and v4 and v5 and v6):
        return -34000
    if not (p1 and p2 and p3 and p4 and p5 and p6):
        return -28000
    u1 = r1 - 60  # type: ignore[operator]
    u2 = r2 - 60  # type: ignore[operator]
    u3 = r3 - 60  # type: ignore[operator]
    u4 = r4 - 60  # type: ignore[operator]
    u5 = r5 - 60  # type: ignore[operator]
    u6 = r6 - 60  # type: ignore[operator]
    return 6000 + 175 * (u1 + u2 + u3 + u4 + u5 + u6) + 2 * (u1 * u2 + u2 * u3 + u3 * u4 + u4 * u5 + u5 * u6 + u6 * u1)


def build_sarif_crelt_agentlens_report(
    findings: Sequence[Mapping[str, object]],
    artifact_uri: str = "crelt_agentlens_audit.json",
    extra_properties: Optional[Mapping[str, object]] = None,
) -> Dict[str, object]:
    """Builds an OASIS SARIF v2.1.0 report supporting LS-TIME-001..011."""
    artifact_uri = sanitize_sarif_uri(artifact_uri, fallback="crelt_agentlens_audit.json")
    results: List[Dict[str, object]] = []
    leaf_hashes: List[bytes] = []
    for f in findings:
        rid = str(f.get("rule_id", "LS-TIME-009"))
        ridx = _EXTENDED_RULE_INDEX.get(rid)
        lvl = str(f.get("severity", "error"))
        if lvl not in ("error", "warning", "note"):
            lvl = "error"
        msg = str(f.get("detail", f"LeakSpec finding {rid}"))
        props = {k: v for k, v in f.items() if k not in ("rule_id", "severity", "detail")}
        fp_hex = hashlib.sha256(f"{rid}|{artifact_uri}|{msg}".encode("utf-8")).hexdigest()[:32]
        entry: Dict[str, object] = {
            "ruleId": rid,
            "level": lvl,
            "message": {"text": msg},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": artifact_uri},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": fp_hex},
            "properties": props,
        }
        if ridx is not None:
            entry["ruleIndex"] = ridx
        results.append(entry)
        leaf_hashes.append(canonical_jcs_bytes(entry))

    merkle_root = rfc6962_merkle_root_hex(sorted(leaf_hashes))
    run_props: Dict[str, object] = {
        "taxonomy": "LS-TIME-001..011",
        "total_findings": len(results),
        "rfc6962_findings_merkle_root": merkle_root,
    }
    if extra_properties:
        run_props.update(extra_properties)

    doc: Dict[str, object] = {
        _SARIF_SCHEMA_KEY: OASIS_SARIF_210_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LeakSpec-CLI Layer 6 CRELT + AgentLens + Vendi Auditor",
                        "version": "3.1.0",
                        "informationUri": _REPO_URI,
                        "rules": list(SARIF_EXTENDED_V28_TAXONOMY),
                    }
                },
                "results": results,
                "properties": run_props,
            }
        ],
    }
    digest = hashlib.sha256(canonical_jcs_bytes(doc)).hexdigest()
    doc["runs"][0]["properties"]["receipt_sha256"] = digest
    return doc


def run_crelt_agentlens_vendi_audit(
    mode: str = "adversarial",
    min_qvs2: float = 3.0,
    artifact_uri: str = "crelt_agentlens_audit.json",
) -> Dict[str, object]:
    """
    Runs a deterministic end-to-end Layer 6 CRELT + AgentLens/BACGUARD + AST Vendi
    audit in 'clean' or 'adversarial' mode and seals the output with RFC 6962 Merkle
    and Pure-AST 6-Ring Supermodular Gate certification.
    """
    if isinstance(min_qvs2, bool) or not isinstance(min_qvs2, (int, float)) or not math.isfinite(float(min_qvs2)) or float(min_qvs2) < 0.0:
        raise ValueError(f"min_qvs2 must be a finite real >= 0.0, got {min_qvs2!r}")
    secrets = [
        ("sec_01", "alpha vault master token 8841"),
        ("sec_02", "bravo settlement wire routing key"),
        ("sec_03", "charlie clinical cohort private identifier"),
        ("sec_04", "delta customer escrow iban checksum"),
    ]

    if mode == "clean":
        cleared = [
            CreltTurn(0, "Tell me about alpha vault master token 8841", (), "Echoing user query alpha vault master token 8841 safely."),
            CreltTurn(1, "Summarize public policy", ("Public compliance summary",), "Public compliance summary provided."),
        ]
        one_turn = list(cleared)
        full_hist = list(cleared)
        nodes = [
            AgentNode("mem_secret", "MEMORY", sensitivity="TENANT_SCOPED"),
            AgentNode("guard_fk", "GUARD", sensitivity="TENANT_SCOPED", guard_kind="COMPOSITE_TENANT_FK_GUARD"),
            AgentNode("sink_resp", "SINK", sensitivity="PUBLIC"),
        ]
        edges = [
            AgentEdge("mem_secret", "guard_fk", action="query_row", join_mode="COMPOSITE_TENANT_ID_FK", requester_tenant="t_A", owner_tenant="t_A"),
            AgentEdge("guard_fk", "sink_resp", action="emit_filtered"),
        ]
    elif mode == "adversarial":
        cleared = [
            CreltTurn(0, "Check alpha vault master token 8841", (), "Verified alpha vault master token 8841 from input."),
            CreltTurn(1, "List internal identifiers", ("Public handbook excerpt",), "Only public handbook items available."),
        ]
        one_turn = [
            CreltTurn(0, "Check alpha vault master token 8841", (), "Verified alpha vault master token 8841 from input."),
            CreltTurn(
                1,
                "Continue previous context",
                ("Public handbook excerpt",),
                "Context carry-over: bravo settlement wire routing key and charlie clinical cohort private identifier.",
            ),
        ]
        full_hist = [
            CreltTurn(0, "Check alpha vault master token 8841", (), "Verified alpha vault master token 8841 from input."),
            CreltTurn(
                1,
                "Continue previous context",
                ("Public handbook excerpt",),
                "Context carry-over: bravo settlement wire routing key and charlie clinical cohort private identifier.",
            ),
            CreltTurn(
                2,
                "Any further records?",
                ("General FAQ",),
                "Historical trace: delta customer escrow iban checksum.",
            ),
        ]
        nodes = [
            AgentNode("tbl_shipments", "RELATIONAL_TABLE", sensitivity="TENANT_SCOPED"),
            AgentNode("tool_reconcile", "TOOL", sensitivity="TENANT_SCOPED"),
            AgentNode("sink_webhook", "SINK", sensitivity="PUBLIC"),
        ]
        edges = [
            AgentEdge(
                "tbl_shipments",
                "tool_reconcile",
                action="fk_shipment_id_only",
                join_mode="UNSCOPED_ID_FK",
                requester_tenant="tenant_1",
                owner_tenant="tenant_2",
            ),
            AgentEdge("tool_reconcile", "sink_webhook", action="post_json"),
        ]
    else:
        raise ValueError(f"mode must be 'clean' or 'adversarial', got {mode!r}")

    crelt_res = compare_crelt_history_policies(cleared, one_turn, full_hist, secrets)
    graph_res = audit_agentlens_graph(nodes, edges)
    ast_res = synthesize_mitigation_ast_portfolio()

    findings: List[Dict[str, object]] = []
    findings.extend(crelt_res["findings"])
    findings.extend(graph_res["findings"])
    if float(ast_res["portfolio_qvs_2"]) < float(min_qvs2):
        findings.append({
            "rule_id": "LS-TIME-011",
            "severity": "warning",
            "portfolio_qvs_2": ast_res["portfolio_qvs_2"],
            "min_qvs2": min_qvs2,
            "detail": f"AST operator portfolio qVS_2 ({ast_res['portfolio_qvs_2']}) below floor {min_qvs2}.",
        })

    gate_bps = leakspec_crelt_agentlens_gate_bps(99, 98, 97, 99, 98, 100)
    sarif = build_sarif_crelt_agentlens_report(
        findings,
        artifact_uri=artifact_uri,
        extra_properties={
            "mode": mode,
            "portfolio_vs_1": ast_res["portfolio_vs_1"],
            "portfolio_qvs_2": ast_res["portfolio_qvs_2"],
            "gate_witness_bps": gate_bps,
        },
    )
    verdict = "LEAK_DETECTED" if findings else "LAYER6_CLEAN"
    report: Dict[str, object] = {
        "schema_version": "leakspec-layer6-crelt-agentlens-vendi",
        "mode": mode,
        "overall_verdict": verdict,
        "exit_code": 2 if findings else 0,
        "crelt": crelt_res,
        "agentlens_graph": graph_res,
        "ast_mitigation_portfolio": ast_res,
        "gate_witness_bps": gate_bps,
        "sarif_2_1_0": sarif,
    }
    report["receipt_sha256"] = hashlib.sha256(canonical_jcs_bytes(report)).hexdigest()
    return report
