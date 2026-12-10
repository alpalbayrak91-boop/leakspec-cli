# SPDX-License-Identifier: MIT
"""Causal point-process diagnostic guard for longitudinal event time series.

Disentangles three distinct sources of apparent self-excitation in finite-horizon
recurrent-event cohorts (such as clinical immunology, infection, or reliability streams):

1. Finite-Horizon Hawkes-Yule Truncation Collapse: unconstrained decay rate beta -> 0+
   (half-life tau = 1 / beta > mean horizon) drives nominal eta = alpha / beta -> 1
   while mimicking linear Yule-Polya birth drift or between-subject frailty.
2. Refractory Dead-Time Masking: treatment or censoring intervals [s_k, e_k] where new
   events cannot be scored create artificial short-lag holes unless transformed to
   cumulative active-risk time A(t).
3. Phantom Contagion from Unmodeled Subject Frailty: static between-subject baseline
   heterogeneity z_i ~ P(z) inflates standard Hawkes LRT against homogeneous Poisson
   even when alpha = 0; audited via closed-form Multiplicative Gamma-Frailty Hawkes
   marginal likelihood, exact N_i-conditional uniform permutation testing, and
   time-reversal (t -> T_i - t) causal-arrow diagnostics.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import random
from typing import Iterable, Sequence

SubjectSeries = tuple[Sequence[float], float]


@dataclass(frozen=True)
class HawkesProfileRow:
    tau_days: float
    beta: float
    mu_hawkes: float
    alpha_hawkes: float
    eta_asymptotic: float
    eta_effective_horizon: float
    ll_hawkes: float
    lrt_hawkes_vs_poisson: float
    ll_frailty_hawkes: float
    alpha_frailty_hawkes: float
    eta_frailty_effective_horizon: float
    k_frailty_hawkes: float
    lrt_frailty_hawkes_vs_frailty: float


@dataclass(frozen=True)
class PermutationAuditResult:
    tau_days: float
    observed_lrt: float
    time_reversed_lrt: float
    causal_arrow_delta_lrt: float
    permutation_p_lrt: float
    short_gap_count: int
    short_gap_threshold: float
    permutation_p_short_gap: float
    regime_classification: str


def validate_series(series: Sequence[SubjectSeries]) -> list[tuple[list[float], float]]:
    if not series:
        raise ValueError("series must be non-empty")
    cleaned: list[tuple[list[float], float]] = []
    for idx, (events, horizon) in enumerate(series):
        if isinstance(horizon, bool) or not isinstance(horizon, (int, float)):
            raise TypeError(f"subject {idx} horizon must be numeric")
        t_end = float(horizon)
        if not math.isfinite(t_end) or t_end <= 0.0:
            raise ValueError(f"subject {idx} horizon must be finite and positive")
        ev_list: list[float] = []
        for ev in events:
            if isinstance(ev, bool) or not isinstance(ev, (int, float)):
                raise TypeError(f"subject {idx} event timestamp must be numeric")
            val = float(ev)
            if not math.isfinite(val) or val <= 0.0 or val > t_end:
                raise ValueError(f"subject {idx} event {val} outside (0, {t_end}]")
            ev_list.append(val)
        ev_list.sort()
        cleaned.append((ev_list, t_end))
    return cleaned


def map_to_active_risk_time(
    events: Sequence[float],
    refractory_intervals: Sequence[tuple[float, float]],
    horizon: float,
) -> tuple[list[float], float]:
    """Transform calendar event timestamps to cumulative active-risk time A(t).

    Subtracts merged refractory dead-time windows [max(0, s), min(horizon, e)]
    while preserving 1-to-1 event count whenever event onsets occur outside
    strictly interior prior refractory windows.
    """
    if isinstance(horizon, bool) or not isinstance(horizon, (int, float)):
        raise TypeError("horizon must be numeric")
    t_end = float(horizon)
    if not math.isfinite(t_end) or t_end <= 0.0:
        raise ValueError("horizon must be finite and positive")

    merged: list[tuple[float, float]] = []
    for raw_s, raw_e in sorted(refractory_intervals):
        a = max(0.0, float(raw_s))
        b = min(t_end, float(raw_e))
        if b > a:
            if merged and a <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], b))
            else:
                merged.append((a, b))

    def active_clock(t_cal: float) -> float:
        dead = 0.0
        for a, b in merged:
            if t_cal <= a:
                break
            dead += min(t_cal, b) - a
        return t_cal - dead

    post_events = sorted(float(s) for s in events if 0.0 < float(s) <= t_end)
    mapped_events = [active_clock(s) for s in post_events]
    active_horizon = max(active_clock(t_end), mapped_events[-1] if mapped_events else 0.0, 1e-6)
    return mapped_events, active_horizon


def effective_branching_ratio(alpha: float, beta: float, horizon_h: float) -> float:
    """Compute finite-horizon effective branching ratio int_0^H alpha * exp(-beta*s) ds."""
    if alpha < 0.0 or beta < 0.0 or horizon_h < 0.0:
        raise ValueError("alpha, beta, and horizon_h must be non-negative")
    if beta <= 1e-12:
        return alpha * horizon_h
    return (alpha / beta) * (1.0 - math.exp(-beta * horizon_h))


def three_event_trigger_causal_arrow(mu: int, alpha: int, x1: int, x2: int) -> int:
    """Exact integer companion to Lean theorem T02_hawkes_three_event_causal_arrow_identity."""
    fwd = mu * (mu + alpha * x1) * (mu + alpha * (x2 + x1 * x2))
    rev = mu * (mu + alpha * x2) * (mu + alpha * (x1 + x1 * x2))
    closed_form = mu * (alpha * alpha) * (x1 * x2) * (x1 - x2)
    if fwd - rev != closed_form:
        raise AssertionError("Causal arrow algebraic identity violated")
    return closed_form


def ll_poisson(series: Sequence[SubjectSeries]) -> tuple[float, float]:
    cleaned = validate_series(series)
    total_events = sum(len(ev) for ev, _ in cleaned)
    total_time = sum(t_end for _, t_end in cleaned)
    if total_events == 0:
        return 0.0, 0.0
    mu = total_events / total_time
    return total_events * math.log(mu) - total_events, mu


def ll_hawkes_ozaki(
    series: Sequence[SubjectSeries],
    mu: float,
    alpha: float,
    beta: float,
) -> float:
    """O(N) recursive log-likelihood for univariate exponential Hawkes (and beta=0 Yule limit)."""
    if mu <= 0.0 or alpha < 0.0 or beta < 0.0:
        return -1e300
    ll = 0.0
    for events, t_end in series:
        rec = 0.0
        prev_t = 0.0
        comp = mu * t_end
        for t_ev in events:
            if beta > 0.0:
                rec *= math.exp(-beta * (t_ev - prev_t))
            lam = mu + alpha * rec
            if lam <= 0.0:
                return -1e300
            ll += math.log(lam)
            rec += 1.0
            prev_t = t_ev
            rem = max(0.0, t_end - t_ev)
            if beta > 1e-12:
                comp += (alpha / beta) * (1.0 - math.exp(-beta * rem))
            else:
                comp += alpha * rem
        ll -= comp
    return ll


def ll_hawkes_bruteforce(
    series: Sequence[SubjectSeries],
    mu: float,
    alpha: float,
    beta: float,
) -> float:
    """Independent O(N^2) pairwise reference log-likelihood for dual-engine verification."""
    if mu <= 0.0 or alpha < 0.0 or beta < 0.0:
        return -1e300
    ll = 0.0
    for events, t_end in series:
        comp = mu * t_end
        for i, t_i in enumerate(events):
            exc = (
                sum(math.exp(-beta * (t_i - events[j])) for j in range(i))
                if beta > 0.0
                else float(i)
            )
            lam = mu + alpha * exc
            if lam <= 0.0:
                return -1e300
            ll += math.log(lam)
            rem = max(0.0, t_end - t_i)
            if beta > 1e-12:
                comp += (alpha / beta) * (1.0 - math.exp(-beta * rem))
            else:
                comp += alpha * rem
        ll -= comp
    return ll


def ll_gamma_poisson(series: Sequence[SubjectSeries], mu: float, k: float) -> float:
    if mu <= 0.0 or k <= 0.0:
        return -1e300
    lgk = math.lgamma(k)
    klk = k * math.log(k)
    lmu = math.log(mu)
    return sum(
        math.lgamma(k + len(ev)) - lgk + klk + len(ev) * lmu - (k + len(ev)) * math.log(k + mu * t_end)
        for ev, t_end in series
    )


def ll_frailty_hawkes(
    series: Sequence[SubjectSeries],
    mu: float,
    alpha: float,
    beta: float,
    k: float,
) -> float:
    """Closed-form marginal log-likelihood integrating out z_i ~ Gamma(k, k)."""
    if mu <= 0.0 or alpha < 0.0 or beta < 0.0 or k <= 0.0:
        return -1e300
    lgk = math.lgamma(k)
    klk = k * math.log(k)
    ll = 0.0
    for events, t_end in series:
        n_ev = len(events)
        rec = 0.0
        prev_t = 0.0
        sum_log_g = 0.0
        comp_g = mu * t_end
        for t_ev in events:
            if beta > 0.0:
                rec *= math.exp(-beta * (t_ev - prev_t))
            g_val = mu + alpha * rec
            if g_val <= 0.0:
                return -1e300
            sum_log_g += math.log(g_val)
            rec += 1.0
            prev_t = t_ev
            rem = max(0.0, t_end - t_ev)
            if beta > 1e-12:
                comp_g += (alpha / beta) * (1.0 - math.exp(-beta * rem))
            else:
                comp_g += alpha * rem
        ll += math.lgamma(k + n_ev) - lgk + klk + sum_log_g - (k + n_ev) * math.log(k + comp_g)
    return ll


def _precompute_suff_stats(
    series: Sequence[SubjectSeries],
    beta: float,
) -> tuple[float, int, list[tuple[int, float, float, list[float]]]]:
    total_time = 0.0
    total_events = 0
    pt_data: list[tuple[int, float, float, list[float]]] = []
    for events, t_end in series:
        total_time += t_end
        n_ev = len(events)
        total_events += n_ev
        rem_sum = 0.0
        s_list: list[float] = []
        rec = 0.0
        prev_t = 0.0
        for t_ev in events:
            if beta > 0.0:
                rec *= math.exp(-beta * (t_ev - prev_t))
            s_list.append(rec)
            rec += 1.0
            prev_t = t_ev
            rem = max(0.0, t_end - t_ev)
            rem_sum += ((1.0 - math.exp(-beta * rem)) / beta) if beta > 1e-12 else rem
        pt_data.append((n_ev, t_end, rem_sum, s_list))
    return total_time, total_events, pt_data


def fit_hawkes_em_fixed_beta(
    series: Sequence[SubjectSeries],
    beta: float,
    max_iter: int = 300,
    tol: float = 1e-10,
) -> tuple[float, float, float]:
    """Veen-Schoenberg EM global MLE for (mu, alpha) at fixed decay rate beta >= 0."""
    cleaned = validate_series(series)
    if beta < 0.0:
        raise ValueError("beta must be non-negative")
    total_time, total_events, pt_data = _precompute_suff_stats(cleaned, beta)
    if total_events == 0:
        return 1e-12, 0.0, -1e-12 * total_time
    denom_alpha = sum(rem for _, _, rem, _ in pt_data)
    all_s = [s_val for _, _, _, s_list in pt_data for s_val in s_list]
    mu = 0.75 * (total_events / total_time)
    alpha = 0.25 * max(beta, 1.0 / max(total_time / len(cleaned), 1.0))
    for _ in range(max_iter):
        sum_pii = 0.0
        for s_val in all_s:
            sum_pii += mu / (mu + alpha * s_val)
        mu_next = max(1e-12, sum_pii / total_time)
        alpha_next = max(0.0, (total_events - sum_pii) / denom_alpha) if denom_alpha > 0.0 else 0.0
        if abs(mu_next - mu) + abs(alpha_next - alpha) < tol:
            mu, alpha = mu_next, alpha_next
            break
        mu, alpha = mu_next, alpha_next
    ll = sum(math.log(mu + alpha * s_val) for s_val in all_s) - mu * total_time - alpha * denom_alpha
    return mu, alpha, ll


def fit_gamma_poisson(series: Sequence[SubjectSeries]) -> tuple[float, float, float]:
    """Profile + golden-section MLE for Gamma-Frailty Poisson (ll, mu, k)."""
    cleaned = validate_series(series)
    ll0, mu0 = ll_poisson(cleaned)
    total_events = sum(len(ev) for ev, _ in cleaned)
    if total_events == 0:
        return ll0, mu0, 1e9

    def eval_log_k(log_k: float) -> tuple[float, float, float]:
        k_val = math.exp(log_k)
        mu = mu0
        for _ in range(25):
            denom = sum((k_val + len(ev)) * t_end / (k_val + mu * t_end) for ev, t_end in cleaned)
            mu = total_events / denom
        return ll_gamma_poisson(cleaned, mu, k_val), mu, k_val

    coarse = [eval_log_k(-2.5 + 0.25 * i) + (-2.5 + 0.25 * i,) for i in range(60)]
    best = max(coarse, key=lambda item: item[0])
    left, right = best[3] - 0.3, best[3] + 0.3
    gr = (math.sqrt(5.0) - 1.0) / 2.0
    for _ in range(20):
        c_pt = right - gr * (right - left)
        d_pt = left + gr * (right - left)
        if eval_log_k(c_pt)[0] > eval_log_k(d_pt)[0]:
            right = d_pt
        else:
            left = c_pt
    ll_opt, mu_opt, k_opt = eval_log_k(0.5 * (left + right))
    return (ll_opt, mu_opt, k_opt) if ll_opt > ll0 + 1e-12 else (ll0, mu0, 1e9)


def fit_frailty_hawkes_fixed_beta(
    series: Sequence[SubjectSeries],
    beta: float,
) -> tuple[float, float, float, float]:
    """Joint Gamma-Frailty Hawkes MLE (ll, mu, alpha, k) at fixed decay rate beta >= 0."""
    cleaned = validate_series(series)
    mu_h, alpha_h, ll_h = fit_hawkes_em_fixed_beta(cleaned, beta)
    total_time, total_events, pt_data = _precompute_suff_stats(cleaned, beta)
    if total_events == 0:
        return ll_h, mu_h, alpha_h, 1e9

    def eval_log_k(log_k: float) -> tuple[float, float, float, float]:
        k_val = math.exp(log_k)
        mu, alpha = max(mu_h, 1e-9), alpha_h
        for _ in range(60):
            sum_pii, denom_mu, denom_al = 0.0, 0.0, 0.0
            for n_ev, t_end, rem_sum, s_list in pt_data:
                comp_g = mu * t_end + alpha * rem_sum
                ez = (k_val + n_ev) / (k_val + comp_g)
                denom_mu += ez * t_end
                denom_al += ez * rem_sum
                for s_val in s_list:
                    sum_pii += mu / (mu + alpha * s_val)
            mu_next = max(1e-12, sum_pii / denom_mu)
            al_next = max(0.0, (total_events - sum_pii) / denom_al) if denom_al > 0.0 else 0.0
            if abs(mu_next - mu) + abs(al_next - alpha) < 1e-9:
                mu, alpha = mu_next, al_next
                break
            mu, alpha = mu_next, al_next
        lgk, klk = math.lgamma(k_val), k_val * math.log(k_val)
        ll_val = 0.0
        for n_ev, t_end, rem_sum, s_list in pt_data:
            comp_g = mu * t_end + alpha * rem_sum
            slog = sum(math.log(mu + alpha * s_val) for s_val in s_list)
            ll_val += math.lgamma(k_val + n_ev) - lgk + klk + slog - (k_val + n_ev) * math.log(k_val + comp_g)
        return ll_val, mu, alpha, k_val

    coarse = [eval_log_k(-2.0 + 0.4 * i) + (-2.0 + 0.4 * i,) for i in range(32)]
    best = max(coarse, key=lambda item: item[0])
    left, right = best[4] - 0.45, best[4] + 0.45
    gr = (math.sqrt(5.0) - 1.0) / 2.0
    for _ in range(16):
        c_pt = right - gr * (right - left)
        d_pt = left + gr * (right - left)
        if eval_log_k(c_pt)[0] > eval_log_k(d_pt)[0]:
            right = d_pt
        else:
            left = c_pt
    ll_opt, mu_opt, al_opt, k_opt = eval_log_k(0.5 * (left + right))
    return (ll_opt, mu_opt, al_opt, k_opt) if ll_opt > ll_h + 1e-12 else (ll_h, mu_h, alpha_h, 1e9)


def profile_hawkes_vs_frailty(
    series: Sequence[SubjectSeries],
    taus_days: Iterable[float] = (7.0, 14.0, 30.0, 60.0, 180.0, float("inf")),
    eval_horizon: float = 180.0,
) -> list[HawkesProfileRow]:
    cleaned = validate_series(series)
    ll0, _ = ll_poisson(cleaned)
    ll_f, _, _ = fit_gamma_poisson(cleaned)
    rows: list[HawkesProfileRow] = []
    for tau in taus_days:
        beta = 0.0 if math.isinf(tau) else 1.0 / float(tau)
        mu_h, al_h, ll_h = fit_hawkes_em_fixed_beta(cleaned, beta)
        ll_bf = ll_hawkes_bruteforce(cleaned, mu_h, al_h, beta)
        if abs(ll_h - ll_bf) > 1e-8:
            raise AssertionError(f"Ozaki vs BruteForce mismatch: {ll_h} != {ll_bf}")
        ll_fh, _, al_fh, k_fh = fit_frailty_hawkes_fixed_beta(cleaned, beta)
        eta_inf = (al_h / beta) if beta > 0.0 else float("inf")
        eta_eff = effective_branching_ratio(al_h, beta, eval_horizon)
        eta_fh_eff = effective_branching_ratio(al_fh, beta, eval_horizon)
        rows.append(
            HawkesProfileRow(
                tau_days=float(tau),
                beta=beta,
                mu_hawkes=mu_h,
                alpha_hawkes=al_h,
                eta_asymptotic=eta_inf,
                eta_effective_horizon=eta_eff,
                ll_hawkes=ll_h,
                lrt_hawkes_vs_poisson=max(0.0, 2.0 * (ll_h - ll0)),
                ll_frailty_hawkes=ll_fh,
                alpha_frailty_hawkes=al_fh,
                eta_frailty_effective_horizon=eta_fh_eff,
                k_frailty_hawkes=k_fh,
                lrt_frailty_hawkes_vs_frailty=max(0.0, 2.0 * (ll_fh - ll_f)),
            )
        )
    return rows


def conditional_uniform_permutation_audit(
    series: Sequence[SubjectSeries],
    tau_days: float,
    short_gap_threshold: float = 30.0,
    n_perm: int = 500,
    seed: int = 20261210,
) -> PermutationAuditResult:
    """Exact distribution-free frailty-invariant test fixing each subject count N_i."""
    cleaned = validate_series(series)
    if n_perm < 10:
        raise ValueError("n_perm must be >= 10")
    beta = 0.0 if math.isinf(tau_days) else 1.0 / float(tau_days)
    ll0, _ = ll_poisson(cleaned)
    _, _, ll_obs = fit_hawkes_em_fixed_beta(cleaned, beta)
    obs_lrt = max(0.0, 2.0 * (ll_obs - ll0))

    rev_series = [(sorted(max(1e-6, t_end - t_ev) for t_ev in ev), t_end) for ev, t_end in cleaned]
    _, _, ll_rev = fit_hawkes_em_fixed_beta(rev_series, beta)
    rev_lrt = max(0.0, 2.0 * (ll_rev - ll0))

    obs_short = sum(
        1 for ev, _ in cleaned for i in range(1, len(ev)) if ev[i] - ev[i - 1] <= short_gap_threshold
    )

    zero_time = sum(t_end for ev, t_end in cleaned if len(ev) == 0)
    active_subjects = [(len(ev), t_end) for ev, t_end in cleaned if len(ev) > 0]
    rng = random.Random(seed)
    ge_lrt = 0
    ge_short = 0

    for _ in range(n_perm):
        perm_ser: list[tuple[list[float], float]] = [([], zero_time)] if zero_time > 0.0 else []
        perm_short = 0
        for count_i, t_end in active_subjects:
            p_ev = sorted(rng.uniform(1e-6, t_end) for _ in range(count_i))
            perm_ser.append((p_ev, t_end))
            for i in range(1, count_i):
                if p_ev[i] - p_ev[i - 1] <= short_gap_threshold:
                    perm_short += 1
        total_t, total_n, pt_data = _precompute_suff_stats(perm_ser, beta)
        denom_al = sum(rem for _, _, rem, _ in pt_data)
        all_s = [s_val for _, _, _, sl in pt_data for s_val in sl]
        mu = 0.75 * (total_n / total_t)
        al = 0.25 * max(beta, 1.0 / 365.0)
        for _ in range(80):
            sum_pii = sum(mu / (mu + al * s_val) for s_val in all_s)
            mu_n = max(1e-12, sum_pii / total_t)
            al_n = max(0.0, (total_n - sum_pii) / denom_al) if denom_al > 0.0 else 0.0
            if abs(mu_n - mu) + abs(al_n - al) < 1e-6:
                mu, al = mu_n, al_n
                break
            mu, al = mu_n, al_n
        ll_p = sum(math.log(mu + al * s_val) for s_val in all_s) - mu * total_t - al * denom_al
        p_lrt = max(0.0, 2.0 * (ll_p - ll0))
        if p_lrt >= obs_lrt - 1e-9:
            ge_lrt += 1
        if perm_short >= obs_short:
            ge_short += 1

    p_val_lrt = (ge_lrt + 1.0) / (n_perm + 1.0)
    p_val_short = (ge_short + 1.0) / (n_perm + 1.0)

    if obs_lrt >= 6.0 and p_val_lrt > 0.90:
        regime = "PHANTOM_CONTAGION_WITH_REFRACTORY_REPULSION"
    elif obs_lrt >= 3.84 and p_val_lrt > 0.20:
        regime = "FRAILTY_CONFOUNDED_PSEUDO_CONTAGION"
    elif math.isinf(tau_days) and obs_lrt >= 3.84 and p_val_lrt <= 0.05:
        regime = "CUMULATIVE_YULE_DRIFT"
    elif p_val_lrt <= 0.05 or p_val_short <= 0.05:
        regime = "GENUINE_SHORT_LAG_CONTAGION"
    else:
        regime = "NULL_OR_SUBTHRESHOLD"

    return PermutationAuditResult(
        tau_days=float(tau_days),
        observed_lrt=obs_lrt,
        time_reversed_lrt=rev_lrt,
        causal_arrow_delta_lrt=obs_lrt - rev_lrt,
        permutation_p_lrt=p_val_lrt,
        short_gap_count=obs_short,
        short_gap_threshold=short_gap_threshold,
        permutation_p_short_gap=p_val_short,
        regime_classification=regime,
    )
