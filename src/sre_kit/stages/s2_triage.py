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

A change is named as the *likely contributing change* only when a signal fired, its
kind matches the fired failure class, and its score reaches ``min_likely_score``.
Otherwise the verdict is "No likely change found" (or "Not enough data" when every
check is unknown). Changes made after the symptoms began are listed separately and
never ranked as causes.

Missing data is never quiet: a check without the samples it needs reports
``unknown`` with the reason. The one exception is an error series with no samples
while total traffic was present: Prometheus returns nothing for a status code that
never occurred, so that counts as zero errors.

Only the resulting compact :class:`EvidenceBundle` is sent to the LLM, and only to
explain it: the ranking and verdict are final before the LLM is called.
"""

from __future__ import annotations

from collections.abc import Iterable

import re
from dataclasses import dataclass
from datetime import datetime, timedelta

from sre_kit.adapters.changes import ChangeStore
from sre_kit.adapters.logs import (
    LogsBackend,
    TracesBackend,
    collect_log_evidence,
    collect_trace_evidence,
    log_selector,
)
from sre_kit.adapters.prometheus import MetricsSource, covering_range
from sre_kit.config import Config, TriageSettings
from sre_kit.llm import LLMClient, deterministic_analysis
from sre_kit.signals import CheckResult
from sre_kit.stages.s2_evidence import (
    ScopeSource,
    build_scope,
    build_symptom,
    check_dependencies,
    estimate_onset_from_data,
    load_report,
    verdict_detail,
)
from sre_kit.models import (
    Finding,
    RuledOut,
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
    Measurements,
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
    min_likely_score: float = 0.6
    #: slack for change timestamps recorded late; 0 = anything after the first bad sample is "later"
    onset_grace_seconds: int = 0
    later_changes_minutes: int = 60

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
    """Check (a): error-rate spike in ``series`` relative to the baseline window.

    A window with no error samples counts as zero errors only if total traffic had
    samples in that window; with no traffic data either, the check is unknown.
    """
    threshold = f">= {cfg.spike_ratio}x baseline and +{cfg.spike_min_delta_rps} rps"
    notes: list[str] = []
    values: list[float] = []
    for label, start, end in (("baseline", w.baseline_start, w.baseline_end), ("incident", w.incident_start, w.incident_end)):
        value = frame.mean(series, start, end)
        if value is None:
            if frame.mean(RPS, start, end) is None:
                return SignalReport(name=name, failure_class=failure_class, state="unknown", threshold=threshold,
                                    detail=f"no {series} or traffic samples in the {label} window")
            value = 0.0
            notes.append(f"no {series} series in the {label} window while traffic was present: counted as 0")
        values.append(value)
    base, obs = values
    fired = obs >= base * cfg.spike_ratio and (obs - base) >= cfg.spike_min_delta_rps
    ratio = f"{obs / base:.1f}x" if base > 0 else ("new errors" if obs > 0 else "no errors")
    detail = f"{series} {base:.2f} -> {obs:.2f} rps ({ratio})"
    if notes:
        detail += "; " + "; ".join(notes)
    return SignalReport(
        name=name,
        failure_class=failure_class,
        state="fired" if fired else "quiet",
        baseline=_r(base),
        observed=_r(obs),
        threshold=threshold,
        detail=detail,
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
        missing = "CPU/memory limit ratio" if not peaks else "traffic"
        return SignalReport(name="saturation_shift", failure_class=FailureClass.SATURATION, state="unknown",
                            threshold=threshold, detail=f"no {missing} samples, so saturation cannot be judged")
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
        state="fired" if saturated and traffic_flat else "quiet",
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
        return SignalReport(name="canary_divergence", failure_class=FailureClass.CANARY, state="unknown",
                            threshold=threshold, detail="no canary/stable split in metrics (no canary running, or not labeled)")
    fired = canary > stable * cfg.canary_ratio and canary >= cfg.canary_min_error
    return SignalReport(
        name="canary_divergence",
        failure_class=FailureClass.CANARY,
        state="fired" if fired else "quiet",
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
    *,
    cutoff: datetime | None = None,
) -> list[CandidateScore]:
    """Check (b) + scoring: rank changes in the lookback window before ``cutoff`` (default: the alert)."""
    cutoff = cutoff or incident.started_at
    lookback = timedelta(minutes=cfg.change_lookback_minutes)
    fired = [s.failure_class for s in signals if s.fired]
    scored: list[CandidateScore] = []
    for change in changes:
        delta = incident.started_at - change.timestamp
        if change.timestamp > cutoff or delta > lookback:
            continue
        minutes = delta.total_seconds() / 60
        proximity = max(0.0, min(1.0, 1 - minutes / cfg.change_lookback_minutes))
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


_SPIKE_SERIES = {"http_401_403_spike": AUTH_ERRORS, "http_502_503_spike": EDGE_ERRORS}


def estimate_onset(frame: MetricFrame, w: AnalysisWindows, signals: list[SignalReport], cfg: TriageConfig) -> datetime | None:
    """Earliest sample in the incident window where a fired error signal crossed its threshold."""
    onsets: list[datetime] = []
    for sig in signals:
        series = _SPIKE_SERIES.get(sig.name)
        if not sig.fired or series is None or sig.baseline is None:
            continue
        values = frame.series.get(series) or []
        for i, v in enumerate(values):
            ts = frame.start + timedelta(seconds=i * frame.step_seconds)
            if not w.incident_start <= ts < w.incident_end:
                continue
            if v is not None and v >= sig.baseline * cfg.spike_ratio and v - sig.baseline >= cfg.spike_min_delta_rps:
                onsets.append(ts)
                break
    return min(onsets) if onsets else None


def decide_verdict(signals: list[SignalReport], candidates: list[CandidateScore],
                   cfg: TriageConfig, *, depends_on: Iterable[str] = ()) -> tuple[str, str | None, list[str]]:
    """The deterministic verdict: a likely change only with a fired signal, a matching kind and a minimum score.

    A change to another service can be the likely change only when the alerting service
    lists that service in ``depends_on``. Otherwise it stays ranked and visible, but it is
    never named, so Mitigation never proposes rolling back an unrelated service.
    """
    fired = [s for s in signals if s.fired]
    unknown = [s for s in signals if s.unknown]
    if not fired:
        if signals and len(unknown) == len(signals):
            return "not_enough_data", None, ["every check is unknown: " + "; ".join(f"{s.name}: {s.detail}" for s in unknown)]
        reasons = ["no signal fired, so no change can be tied to a symptom"]
        if unknown:
            reasons.append("could not check: " + ", ".join(s.name for s in unknown))
        return "no_likely_change", None, reasons
    deps = set(depends_on)
    other = [c for c in candidates if c.matched_class is not None and c.service_match < 1.0
             and c.change.service not in deps]
    matching = [c for c in candidates if c.matched_class is not None and c not in other]
    unrelated = (f"not named: {', '.join(sorted({c.change.service for c in other}))} "
                 "is not listed in this service's depends_on") if other else None
    if not candidates:
        return "no_likely_change", None, ["no change events in the lookback window before onset"]
    if not matching:
        reasons = ["fired: " + ", ".join(s.name for s in fired)]
        if unrelated:
            reasons.append("the only changes whose kind matches are to other services; " + unrelated)
        else:
            reasons.append("no change in the lookback window has a kind that matches the fired failure class")
        return "no_likely_change", None, reasons
    best = matching[0]
    if best.score < cfg.min_likely_score:
        return "no_likely_change", None, [
            f"best matching change {best.change.id} scores {best.score:.2f}, below the minimum {cfg.min_likely_score:.2f}",
            *([unrelated] if unrelated else []),
        ]
    return "likely_change", best.change.id, [
        f"{best.change.id}: {'; '.join(best.reasons)}; score {best.score:.2f} >= {cfg.min_likely_score:.2f}",
    ]


def measure(frame: MetricFrame, w: AnalysisWindows, signals: list[SignalReport]) -> Measurements:
    """Failed and total requests in the incident window, from the metrics themselves."""
    step = frame.step_seconds
    notes: list[str] = []

    def total(name: str) -> float | None:
        values = [v for i, v in enumerate(frame.series.get(name) or [])
                  if v is not None and w.incident_start <= frame.start + timedelta(seconds=i * step) < w.incident_end]
        return sum(values) * step if values else None

    total_requests = total(RPS)
    error_series = [_SPIKE_SERIES[s.name] for s in signals if s.fired and s.name in _SPIKE_SERIES]
    failed: float | None = None
    if error_series and total_requests is not None:
        failed = sum(total(name) or 0.0 for name in error_series)
    elif not error_series:
        notes.append("no fired error signal, so failed requests were not counted")
    else:
        notes.append("no traffic samples in the incident window")
    return Measurements(
        total_requests=round(total_requests, 1) if total_requests is not None else None,
        failed_requests=round(failed, 1) if failed is not None else None,
        error_ratio=round(failed / total_requests, 5) if failed is not None and total_requests else None,
        baseline_rps=_r(frame.mean(RPS, w.baseline_start, w.baseline_end), 2),
        window_minutes=(w.incident_end - w.incident_start).total_seconds() / 60,
        notes=notes,
    )


def triage(
    incident: Incident,
    metrics: MetricsSource,
    changes: ChangeStore,
    *,
    llm: LLMClient | None = None,
    cfg: TriageConfig | None = None,
    logs: LogsBackend | None = None,
    traces: TracesBackend | None = None,
    log_selector_template: str | None = None,
    trace_service: str | None = None,
    slow_ms: float = 500.0,
    detection: list[CheckResult] | None = None,
    detection_error: str | None = None,
    config: Config | None = None,
    scope: ScopeSource | None = None,
    ruled_out: list[RuledOut] | None = None,
    findings: list[Finding] | None = None,
) -> EvidenceBundle:
    """Assemble the evidence bundle for an incident and attach an analysis.

    ``logs`` and ``traces`` are optional read-only backends: error-log counts by
    pattern and slow/failed trace links are added as evidence (redacted). They are
    context for a person and never change the ranking.

    If the metrics source fails, every check is reported unknown with the reason and
    ``triage_error`` is set; change events are still listed so a person can see them.
    With ``llm=None`` the analysis is deterministic; otherwise the LLM explains the
    already-final verdict and any failure falls back to the deterministic text.

    The onset is estimated from the samples (:func:`estimate_onset_from_data`). When it
    is earlier than the default incident window, the windows move back so the baseline
    is measured before the symptoms began. ``detection`` (the nine signal groups),
    ``config`` (dependencies, scope labels) and ``scope`` (per-label breakdown) feed the
    Symptom, Scope, Dependencies and Load tiles; each is unknown with the reason when
    missing. ``ruled_out`` changes are never ranked; ``findings`` are listed as a
    person's evidence and never change the score.
    """
    cfg = cfg or TriageConfig()
    settings = config.triage if config else TriageSettings()
    svc = config.service(incident.service) if config else None
    windows = compute_windows(incident.started_at, cfg)
    start, end = covering_range(
        min(windows.baseline_start,
            incident.started_at - timedelta(minutes=settings.onset_search_minutes + cfg.baseline_minutes)),
        windows.incident_end)
    triage_error: str | None = None
    try:
        frame = metrics.fetch(incident.service, incident.namespace, start, end)
    except Exception as exc:  # noqa: BLE001 - any metrics failure must degrade to "unknown", not lose the incident
        triage_error = f"Prometheus query failed: {type(exc).__name__}: {exc}"
        frame = MetricFrame(service=incident.service, start=start, series={})
    onset_est = estimate_onset_from_data(frame, incident.started_at, cfg, search_minutes=settings.onset_search_minutes)
    if triage_error:
        onset_est.detail = f"metrics unavailable ({triage_error}); " + onset_est.detail.split("; ", 1)[-1]
    if onset_est.method == "data" and onset_est.at < windows.incident_start:
        windows = windows_from_onset(onset_est.at, incident.started_at, cfg)
    signals = run_checks(frame, windows, cfg)
    if triage_error:
        for sig in signals:
            sig.detail = f"metrics unavailable ({triage_error})"
    onset = estimate_onset(frame, windows, signals, cfg)
    cutoff = min(incident.started_at, onset + timedelta(seconds=cfg.onset_grace_seconds)) if onset else incident.started_at
    in_range = changes.between(
        incident.started_at - timedelta(minutes=cfg.change_lookback_minutes),
        max(windows.incident_end, incident.started_at + timedelta(minutes=cfg.later_changes_minutes)),
    )
    out_ids = {r.change_id for r in ruled_out or []}
    all_scored = score_candidates(in_range, incident, signals, cfg, cutoff=cutoff)
    candidates = [c for c in all_scored if c.change.id not in out_ids]
    for i, cand in enumerate(candidates, start=1):
        cand.rank = i
    ruled = [r.model_copy(update={"candidate": next((c for c in all_scored if c.change.id == r.change_id), None)})
             for r in ruled_out or []]
    later = sorted((c for c in in_range if c.timestamp > cutoff and c.id not in out_ids), key=lambda c: c.timestamp)
    verdict, likely, reasons = decide_verdict(signals, candidates, cfg, depends_on=svc.depends_on if svc else ())
    if onset:
        reasons.append(f"symptoms began at {onset:%H:%M}Z (first sample over threshold)")
    if ruled:
        reasons.append(f"ruled out by a person and not ranked: {', '.join(r.change_id for r in ruled)}")
    if later:
        reasons.append(f"{len(later)} change(s) made after symptoms began are listed separately and cannot be the cause")
    bundle = EvidenceBundle(
        incident=incident,
        windows=windows,
        signals=signals,
        candidates=candidates,
        verdict=verdict,  # type: ignore[arg-type]
        verdict_reasons=reasons,
        likely_change_id=likely,
        later_changes=later,
        measurements=measure(frame, windows, signals).model_copy(update={"onset_at": onset}),
        triage_error=triage_error,
        logs=(collect_log_evidence(logs, log_selector(log_selector_template, incident.service, incident.namespace),
                                   windows) if logs else None),
        traces=(collect_trace_evidence(traces, trace_service or incident.service, windows, slow_ms=slow_ms)
                if traces else None),
        onset=onset_est,
        ruled_out=ruled,
        findings=list(findings or []),
        weights={"proximity": cfg.w_proximity, "class": cfg.w_class, "service": cfg.w_service},
    )
    bundle.symptom = build_symptom(incident.service, signals, detection, detection_error=detection_error)
    bundle.capacity = load_report(frame, windows, signals, cfg, surge_ratio=settings.surge_ratio)
    if triage_error:
        bundle.capacity = bundle.capacity.model_copy(update={"verdict": "unknown",
                                                     "detail": f"metrics unavailable ({triage_error})"})
    bundle.dependencies = check_dependencies(incident.service, svc, bundle.symptom, detection)
    bundle.scope = build_scope(incident.service, svc, config or Config(), windows, bundle.symptom, detection,
                               scope, cfg, labels=settings.scope_labels)
    bundle.verdict_detail = verdict_detail(bundle)
    bundle.analysis = llm.analyze(bundle) if llm else deterministic_analysis(bundle)
    return bundle


def windows_from_onset(onset: datetime, alert_at: datetime, cfg: TriageConfig) -> AnalysisWindows:
    """Windows that start at a data-estimated onset (the baseline is the stretch before it)."""
    end = max(onset + timedelta(minutes=cfg.context_minutes), alert_at)
    return AnalysisWindows(baseline_start=onset - timedelta(minutes=cfg.baseline_minutes), baseline_end=onset,
                           incident_start=onset, incident_end=end)


def failed_bundle(incident: Incident, cfg: TriageConfig, reason: str) -> EvidenceBundle:
    """Evidence for a triage run that crashed: every check unknown, no ranking, the reason kept."""
    windows = compute_windows(incident.started_at, cfg)
    signals = [
        SignalReport(name=name, failure_class=fc, state="unknown", threshold="-", detail=f"not checked ({reason})")
        for name, fc in (
            ("http_401_403_spike", FailureClass.AUTH),
            ("http_502_503_spike", FailureClass.EDGE),
            ("saturation_shift", FailureClass.SATURATION),
            ("canary_divergence", FailureClass.CANARY),
        )
    ]
    bundle = EvidenceBundle(incident=incident, windows=windows, signals=signals, candidates=[],
                            verdict="not_enough_data", verdict_reasons=[reason], triage_error=reason)
    bundle.analysis = deterministic_analysis(bundle)
    return bundle
