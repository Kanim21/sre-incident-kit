"""Stage 2 - Triage: the Config-Change Correlator.

All math is deterministic. Four checks run over a baseline window and an incident window:

a) HTTP spikes: 401/403 (auth/IAM/rotated secret) and 502/503 (ingress/LB/timeout) vs a
   15-minute baseline.
b) Change markers: deployment/config events from the SQLite store inside the lookback.
c) Traffic-adjusted saturation: CPU or memory >= 95% of limit while RPS stays within +/-10%.
d) Canary divergence: ``canary_err_rate > baseline_err_rate * 3``.

Each candidate change is scored as::

    score = w_prox * proximity + w_class * class_match + w_svc * service_match

``proximity`` decays linearly from 1 (at the alert) to 0 (at the lookback edge),
``class_match`` is 1.0 when the change kind is the classic cause of a fired signal
(0.5 for a plausible-but-secondary kind, upgraded to 1.0 when the diff mentions a
class keyword), and ``service_match`` is 1.0 for the alerting service, else 0.3.

Only the resulting compact :class:`EvidenceBundle` is sent to the LLM.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta

from sre_kit.adapters.changes import ChangeStore
from sre_kit.adapters.prometheus import MetricsSource, covering_range
from sre_kit.llm import LLMClient, deterministic_analysis
from sre_kit.models import (
    AUTH_ERRORS,
    BASELINE_ERR,
    CANARY_ERR,
    CPU_RATIO,
    EDGE_ERRORS,
    MEM_RATIO,
    RPS,
    AnalysisWindows,
    CandidateScore,
    ChangeEvent,
    ChangeKind,
    EvidenceBundle,
    FailureClass,
    Incident,
    MetricFrame,
    SignalReport,
)


@dataclass(frozen=True)
class TriageConfig:
    """Thresholds and weights. Defaults match the documented checks."""

    baseline_minutes: int = 15
    onset_lookback_minutes: int = 10  # burn-rate alerts fire after errors begin
    context_minutes: int = 20  # incident window length (15-30)
    change_lookback_minutes: int = 120
    spike_ratio: float = 3.0
    spike_min_delta_rps: float = 0.5
    saturation_threshold: float = 0.95
    traffic_tolerance: float = 0.10
    canary_ratio: float = 3.0
    canary_min_error: float = 0.01
    w_proximity: float = 0.35
    w_class: float = 0.50
    w_service: float = 0.15
    other_service_match: float = 0.3

    def __post_init__(self) -> None:
        if not 15 <= self.context_minutes <= 30:
            raise ValueError("context_minutes must be between 15 and 30")


#: change kinds that classically cause each failure class (primary) or plausibly can (secondary)
CLASS_KINDS: dict[FailureClass, tuple[set[ChangeKind], set[ChangeKind]]] = {
    FailureClass.AUTH: ({ChangeKind.SECRET, ChangeKind.IAM}, {ChangeKind.CONFIG, ChangeKind.DEPLOY}),
    FailureClass.EDGE: (
        {ChangeKind.INGRESS, ChangeKind.TERRAFORM},
        {ChangeKind.CONFIG, ChangeKind.DEPLOY},
    ),
    FailureClass.SATURATION: (
        {ChangeKind.DEPLOY},
        {ChangeKind.CONFIG, ChangeKind.FEATURE_FLAG, ChangeKind.TERRAFORM},
    ),
    FailureClass.CANARY: ({ChangeKind.DEPLOY}, {ChangeKind.CONFIG, ChangeKind.FEATURE_FLAG}),
}

CLASS_KEYWORDS: dict[FailureClass, re.Pattern[str]] = {
    FailureClass.AUTH: re.compile(r"secret|token|credential|iam|rbac|oauth|jwt|api[-_ ]?key|cert|auth", re.I),
    FailureClass.EDGE: re.compile(r"timeout|ingress|\blb\b|load ?balancer|proxy|upstream|keepalive|gateway", re.I),
    FailureClass.SATURATION: re.compile(r"memory|\bmem\b|cpu|limit|heap|cache|pool|worker|thread|buffer", re.I),
    FailureClass.CANARY: re.compile(r"canary|rollout|image|version|v\d+\.\d+", re.I),
}


def compute_windows(started_at: datetime, cfg: TriageConfig) -> AnalysisWindows:
    """Incident window starts ``onset_lookback`` before the alert; baseline precedes it."""
    incident_start = started_at - timedelta(minutes=cfg.onset_lookback_minutes)
    return AnalysisWindows(
        baseline_start=incident_start - timedelta(minutes=cfg.baseline_minutes),
        baseline_end=incident_start,
        incident_start=incident_start,
        incident_end=incident_start + timedelta(minutes=cfg.context_minutes),
    )


def _r(value: float | None, digits: int = 4) -> float | None:
    return round(value, digits) if value is not None else None


def check_http_spike(
    frame: MetricFrame,
    w: AnalysisWindows,
    cfg: TriageConfig,
    *,
    series: str,
    name: str,
    failure_class: FailureClass,
) -> SignalReport:
    """Check (a): error-rate spike in ``series`` relative to the baseline window."""
    base = frame.mean(series, w.baseline_start, w.baseline_end)
    obs = frame.mean(series, w.incident_start, w.incident_end)
    threshold = f">= {cfg.spike_ratio}x baseline and +{cfg.spike_min_delta_rps} rps"
    if base is None or obs is None:
        return SignalReport(name=name, failure_class=failure_class, fired=False, threshold=threshold,
                            detail=f"no data for {series}")
    fired = obs >= base * cfg.spike_ratio and (obs - base) >= cfg.spike_min_delta_rps
    ratio = obs / base if base > 0 else float("inf")
    return SignalReport(
        name=name,
        failure_class=failure_class,
        fired=fired,
        baseline=_r(base),
        observed=_r(obs),
        threshold=threshold,
        detail=f"{series} {base:.2f} -> {obs:.2f} rps ({ratio:.1f}x)",
    )


def check_saturation(frame: MetricFrame, w: AnalysisWindows, cfg: TriageConfig) -> SignalReport:
    """Check (c): CPU/memory at >= 95% of limit with RPS within +/-10% of baseline."""
    threshold = f">= {cfg.saturation_threshold:.0%} of limit, RPS within +/-{cfg.traffic_tolerance:.0%}"
    rps_base = frame.mean(RPS, w.baseline_start, w.baseline_end)
    rps_obs = frame.mean(RPS, w.incident_start, w.incident_end)
    peaks: list[tuple[str, float, float]] = []
    for series in (CPU_RATIO, MEM_RATIO):
        peak = frame.max(series, w.incident_start, w.incident_end)
        base = frame.mean(series, w.baseline_start, w.baseline_end)
        if peak is not None and base is not None:
            peaks.append((series, base, peak))
    if not peaks or rps_base is None or rps_obs is None or rps_base <= 0:
        return SignalReport(name="saturation_shift", failure_class=FailureClass.SATURATION, fired=False,
                            threshold=threshold, detail="no saturation or traffic data")
    series, base, peak = max(peaks, key=lambda p: p[2])
    traffic_delta = rps_obs / rps_base - 1
    saturated = peak >= cfg.saturation_threshold and base < cfg.saturation_threshold
    traffic_flat = abs(traffic_delta) <= cfg.traffic_tolerance
    if saturated and not traffic_flat:
        detail = f"{series} peaked {peak:.0%} but traffic moved {traffic_delta:+.0%} (explained by load)"
    else:
        detail = f"{series} {base:.0%} -> peak {peak:.0%} of limit, traffic {traffic_delta:+.0%}"
    return SignalReport(
        name="saturation_shift",
        failure_class=FailureClass.SATURATION,
        fired=saturated and traffic_flat,
        baseline=_r(base),
        observed=_r(peak),
        threshold=threshold,
        detail=detail,
    )


def check_canary(frame: MetricFrame, w: AnalysisWindows, cfg: TriageConfig) -> SignalReport:
    """Check (d): canary error ratio > baseline (stable) error ratio * 3."""
    threshold = f"canary > {cfg.canary_ratio}x stable and >= {cfg.canary_min_error:.0%}"
    canary = frame.mean(CANARY_ERR, w.incident_start, w.incident_end)
    stable = frame.mean(BASELINE_ERR, w.incident_start, w.incident_end)
    if canary is None or stable is None:
        return SignalReport(name="canary_divergence", failure_class=FailureClass.CANARY, fired=False,
                            threshold=threshold, detail="no canary/stable split in metrics")
    fired = canary > stable * cfg.canary_ratio and canary >= cfg.canary_min_error
    return SignalReport(
        name="canary_divergence",
        failure_class=FailureClass.CANARY,
        fired=fired,
        baseline=_r(stable),
        observed=_r(canary),
        threshold=threshold,
        detail=f"canary error {canary:.2%} vs stable {stable:.2%}",
    )


def run_checks(frame: MetricFrame, w: AnalysisWindows, cfg: TriageConfig) -> list[SignalReport]:
    """Run the metric checks (a), (c), (d)."""
    return [
        check_http_spike(frame, w, cfg, series=AUTH_ERRORS, name="http_401_403_spike", failure_class=FailureClass.AUTH),
        check_http_spike(frame, w, cfg, series=EDGE_ERRORS, name="http_502_503_spike", failure_class=FailureClass.EDGE),
        check_saturation(frame, w, cfg),
        check_canary(frame, w, cfg),
    ]


def class_match(change: ChangeEvent, failure_class: FailureClass) -> tuple[float, str | None]:
    """How well a change's kind and diff explain one failure class."""
    primary, secondary = CLASS_KINDS[failure_class]
    keyword = CLASS_KEYWORDS[failure_class].search(change.diff_summary)
    if change.kind in primary:
        return 1.0, f"{change.kind.value} is a classic cause of {failure_class.value} failures"
    if change.kind in secondary and keyword:
        return 1.0, f"diff mentions '{keyword.group(0)}' ({failure_class.value})"
    if change.kind in secondary:
        return 0.5, f"{change.kind.value} can cause {failure_class.value} failures"
    return 0.0, None


def score_candidates(
    changes: list[ChangeEvent],
    incident: Incident,
    signals: list[SignalReport],
    cfg: TriageConfig,
) -> list[CandidateScore]:
    """Check (b) + scoring: rank changes in the lookback window before the alert."""
    lookback = timedelta(minutes=cfg.change_lookback_minutes)
    fired = [s.failure_class for s in signals if s.fired]
    scored: list[CandidateScore] = []
    for change in changes:
        delta = incident.started_at - change.timestamp
        if delta < timedelta(0) or delta > lookback:
            continue
        minutes = delta.total_seconds() / 60
        proximity = 1 - minutes / cfg.change_lookback_minutes
        best, best_class, best_reason = 0.0, None, None
        for fc in fired:
            value, reason = class_match(change, fc)
            if value > best:
                best, best_class, best_reason = value, fc, reason
        service = 1.0 if change.service == incident.service else cfg.other_service_match
        score = cfg.w_proximity * proximity + cfg.w_class * best + cfg.w_service * service
        reasons = [f"{minutes:.0f} min before alert (proximity {proximity:.2f})"]
        reasons.append(best_reason or ("no fired signal matches this change kind" if fired else "no signals fired"))
        reasons.append("same service" if service == 1.0 else f"different service ({change.service})")
        scored.append(
            CandidateScore(
                rank=0,
                change=change,
                score=round(score, 4),
                proximity=round(proximity, 4),
                class_match=best,
                service_match=service,
                matched_class=best_class,
                minutes_before_alert=round(minutes, 2),
                reasons=reasons,
            )
        )
    scored.sort(key=lambda c: (-c.score, c.minutes_before_alert, c.change.id))
    for i, cand in enumerate(scored, start=1):
        cand.rank = i
    return scored


def triage(
    incident: Incident,
    metrics: MetricsSource,
    changes: ChangeStore,
    *,
    llm: LLMClient | None = None,
    cfg: TriageConfig | None = None,
) -> EvidenceBundle:
    """Assemble the evidence bundle for an incident and attach an analysis.

    With ``llm=None`` the analysis is deterministic; otherwise the LLM summarizes the
    compact bundle and any failure falls back to the deterministic analysis.
    """
    cfg = cfg or TriageConfig()
    windows = compute_windows(incident.started_at, cfg)
    start, end = covering_range(windows.baseline_start, windows.incident_end)
    frame = metrics.fetch(incident.service, incident.namespace, start, end)
    signals = run_checks(frame, windows, cfg)
    candidates_in_range = changes.between(
        incident.started_at - timedelta(minutes=cfg.change_lookback_minutes), incident.started_at
    )
    candidates = score_candidates(candidates_in_range, incident, signals, cfg)
    bundle = EvidenceBundle(incident=incident, windows=windows, signals=signals, candidates=candidates)
    bundle.analysis = llm.analyze(bundle) if llm else deterministic_analysis(bundle)
    return bundle
