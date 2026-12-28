"""Stage 2 - Triage: the evidence behind each Triage tile.

Everything here is deterministic Python over metric samples, PromQL results and the
incident store. The LLM never sees raw data and never changes anything computed here.

* :func:`build_symptom`: what is failing, from every signal group (fired, quiet or unknown).
* :func:`estimate_onset_from_data`: when it started, from the first bad sample of the run
  that leads up to the alert. Only when no series shows one is the onset assumed
  (``onset_lookback_minutes`` before the alert), and it then says so.
* :func:`build_scope`: which services, clusters, endpoints, versions and pods are affected.
* :func:`check_dependencies`: whether the fault starts here or in a service this one calls.
* :func:`load_report`: a traffic surge, a fault, both or neither.
* :func:`similar_incidents`: earlier incidents that look like this one, and what fixed them.
* :func:`verdict_detail`: evidence for and against the verdict, what couldn't be checked,
  and a read-only command to confirm it.

Missing data is unknown with the reason. It is never counted as quiet.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, Protocol

from sre_kit.adapters.prometheus import QueryError
from sre_kit.config import Config, ServiceConfig
from sre_kit.llm import is_read_only_command, primary_failure_class, verification_command
from sre_kit.models import (
    AUTH_ERRORS,
    BASELINE_ERR,
    CANARY_ERR,
    CPU_RATIO,
    EDGE_ERRORS,
    MEM_RATIO,
    RPS,
    AnalysisWindows,
    DependencyReport,
    DependencyStatus,
    EvidenceBundle,
    LoadReport,
    MetricFrame,
    OnsetEstimate,
    PastIncident,
    ScopeDimension,
    ScopeValue,
    SignalReport,
    SignalState,
    Symptom,
    SymptomCheck,
    SymptomGroup,
    VerdictDetail,
)
from sre_kit.signals import CLUSTER, GROUPS, CheckResult, render

if TYPE_CHECKING:
    from sre_kit.stages.s2_triage import TriageConfig
    from sre_kit.store import IncidentStore

#: the triage metric checks and the signal group each belongs to
CHECK_GROUP = {"http_401_403_spike": "errors", "http_502_503_spike": "errors", "saturation_shift": "saturation",
               "canary_divergence": "canary"}
CHECK_TITLE = {"http_401_403_spike": "401/403 spike against baseline", "http_502_503_spike": "502/503 spike against baseline",
               "saturation_shift": "CPU/memory at limit without more traffic", "canary_divergence": "Canary errors against stable"}
#: Detection states as triage states (missing data and missing connections are both unknown)
_STATE: dict[str, SignalState] = {"firing": "fired", "warning": "fired", "healthy": "quiet", "unknown": "unknown",
                                  "not_configured": "unknown"}
SCOPE_DIMENSIONS = ("services", "clusters", "endpoints", "versions", "pods")
#: request errors used to split the scope (server errors plus auth failures)
SCOPE_ERROR_CODES = "5..|401|403"


# ---------------------------------------------------------------------------
# Symptom
# ---------------------------------------------------------------------------


def _group_state(checks: list[tuple[SymptomCheck, bool]]) -> tuple[SignalState, str]:
    """A group's state from its checks. ``bool`` marks a check whose integration isn't connected.

    Fired if any check fired. Otherwise unknown if any connected check had no data, quiet
    if every connected check had data, and unknown when nothing is connected at all.
    """
    connected = [c for c, off in checks if not off]
    fired = [c for c in connected if c.state == "fired"]
    if fired:
        c = fired[0]
        more = f" (+{len(fired) - 1} more)" if len(fired) > 1 else ""
        return "fired", f"{c.title}{': ' + c.value if c.value else ''}{more}. {c.reason}".strip()
    if not checks:
        return "unknown", "no checks in this group for this service"
    if not connected:
        return "unknown", "not connected: " + checks[0][0].reason
    unknown = [c for c in connected if c.state == "unknown"]
    if unknown:
        return "unknown", f"{len(unknown)} of {len(connected)} checks had no data: {unknown[0].reason}"
    return "quiet", f"{len(connected)} check{'s' if len(connected) != 1 else ''} within thresholds"


def symptom_groups(service: str, signals: list[SignalReport], detection: list[CheckResult] | None, *,
                   detection_error: str | None = None, services: Iterable[str] | None = None) -> list[SymptomGroup]:
    """Every signal group for ``service`` (plus cluster-wide checks), each fired, quiet or unknown."""
    out = []
    for key, title in GROUPS:
        items: list[tuple[SymptomCheck, bool]] = []
        for s in signals:
            if CHECK_GROUP.get(s.name) == key:
                items.append((SymptomCheck(check=s.name, title=CHECK_TITLE.get(s.name, s.name), service=service,
                                           state=s.state, reason=s.detail, source="triage"), False))
        if detection is not None:
            for r in detection:
                if r.group != key or r.service not in (service, CLUSTER):
                    continue
                items.append((SymptomCheck(check=r.check, title=r.title, service=r.service, state=_STATE[r.state],
                                           value=r.value_text() if r.state != "not_configured" else "",
                                           reason=r.reason or ("within thresholds" if r.state == "healthy" else ""),
                                           source=r.source), r.state == "not_configured"))
        if detection is None and not items:
            why = detection_error or "detection signals were not evaluated"
            out.append(SymptomGroup(group=key, title=title, state="unknown", detail=why))
            continue
        state, detail = _group_state(items)
        if detection is None and state != "fired":
            detail += f"; other {title.lower()} checks were not evaluated ({detection_error or 'no signal engine'})"
            state = "unknown" if state == "quiet" else state
        out.append(SymptomGroup(group=key, title=title, state=state, detail=detail, checks=[c for c, _ in items]))
    return out


def build_symptom(service: str, signals: list[SignalReport], detection: list[CheckResult] | None, *,
                  detection_error: str | None = None) -> Symptom:
    """Name what is failing, using every signal group."""
    groups = symptom_groups(service, signals, detection, detection_error=detection_error)
    fired = [g for g in groups if g.state == "fired"]
    unknown = [g for g in groups if g.state == "unknown"]
    if fired:
        names = ", ".join(g.title for g in fired)
        headline = f"{service}: {names} failing. {fired[0].detail}"
    elif len(unknown) == len(groups):
        headline = f"{service}: not enough data to say what is failing"
    else:
        headline = f"{service}: nothing is failing in the data"
    if unknown and fired or (unknown and len(unknown) != len(groups)):
        headline += f" ({len(unknown)} group{'s' if len(unknown) != 1 else ''} unknown)"
    return Symptom(headline=headline, groups=groups, detection_error=detection_error)


# ---------------------------------------------------------------------------
# Onset
# ---------------------------------------------------------------------------


def _ts(frame: MetricFrame, i: int) -> datetime:
    return frame.start + timedelta(seconds=i * frame.step_seconds)


def _index(frame: MetricFrame, at: datetime) -> int:
    return int((at - frame.start).total_seconds() // frame.step_seconds)


def _value(frame: MetricFrame, name: str, i: int) -> float | None:
    values = frame.series.get(name) or []
    if 0 <= i < len(values):
        v = values[i]
        if v is not None and v == v:
            return float(v)
    return None


def _run_start(bad: list[bool | None], last: int, first: int) -> int | None:
    """Start of the bad run that ends at or before ``last``; single-sample gaps are allowed."""
    end = next((i for i in range(last, first - 1, -1) if bad[i]), None)
    if end is None:
        return None
    start, i = end, end - 1
    while i >= first:
        if bad[i]:
            start, i = i, i - 1
        elif i - 1 >= first and bad[i - 1]:
            start, i = i - 1, i - 2  # one quiet or missing sample inside the run
        else:
            break
    return start


def estimate_onset_from_data(frame: MetricFrame, alert_at: datetime, cfg: TriageConfig, *,
                             search_minutes: int = 60) -> OnsetEstimate:
    """When the symptoms started, from the samples.

    Error series (401/403, 502/503, canary against stable) are compared with a reference
    level measured before the search window. The onset is the first bad sample of the run
    that leads up to the alert. CPU and memory at the limit are used only when no error
    series shows a run. With no run anywhere, the onset is assumed and the detail says so.
    """
    n = max((len(v) for v in frame.series.values()), default=0)
    assumed_at = alert_at - timedelta(minutes=cfg.onset_lookback_minutes)

    def assumed(why: str) -> OnsetEstimate:
        return OnsetEstimate(at=assumed_at, method="assumed", minutes_before_alert=float(cfg.onset_lookback_minutes),
                             detail=f"{why}; assumed {cfg.onset_lookback_minutes} minutes before the alert "
                                    "(burn-rate alerts fire after errors begin)")

    if n == 0:
        return assumed("no metric samples")
    last = min(n - 1, _index(frame, alert_at))
    first = max(0, _index(frame, alert_at - timedelta(minutes=search_minutes)))
    if last < first:
        return assumed("no samples before the alert")
    ref_end = first
    ref_start = max(0, _index(frame, alert_at - timedelta(minutes=search_minutes + cfg.baseline_minutes)))
    if ref_end - ref_start < 3:  # not enough history before the search window: use the first samples there are
        ref_start, ref_end = 0, min(n, max(3, cfg.baseline_minutes))

    def ref_mean(name: str) -> float | None:
        vals = [v for i in range(ref_start, ref_end) if (v := _value(frame, name, i)) is not None]
        if vals:
            return sum(vals) / len(vals)
        has_traffic = any(_value(frame, RPS, i) is not None for i in range(ref_start, ref_end))
        return 0.0 if has_traffic else None  # no error series while traffic flowed: zero errors

    found: list[tuple[int, str, str]] = []
    for name, label in ((AUTH_ERRORS, "401/403 rate"), (EDGE_ERRORS, "502/503 rate")):
        ref = ref_mean(name)
        if ref is None:
            continue
        bad: list[bool | None] = [None] * n
        for i in range(first, last + 1):
            v = _value(frame, name, i)
            bad[i] = v is not None and v >= ref * cfg.spike_ratio and v - ref >= cfg.spike_min_delta_rps
        start = _run_start(bad, last, first)
        if start is not None:
            found.append((start, name, f"{label} rose from {ref:.2f} to {_value(frame, name, start):.2f} rps"))
    bad = [None] * n
    for i in range(first, last + 1):
        c, s = _value(frame, CANARY_ERR, i), _value(frame, BASELINE_ERR, i)
        bad[i] = c is not None and s is not None and c > s * cfg.canary_ratio and c >= cfg.canary_min_error
    start = _run_start(bad, last, first)
    if start is not None:
        found.append((start, CANARY_ERR, f"canary errors {_value(frame, CANARY_ERR, start):.2%} against stable "
                                         f"{_value(frame, BASELINE_ERR, start):.2%}"))
    if not found:
        for name in (CPU_RATIO, MEM_RATIO):
            bad = [None] * n
            for i in range(first, last + 1):
                v = _value(frame, name, i)
                bad[i] = v is not None and v >= cfg.saturation_threshold
            start = _run_start(bad, last, first)
            if start is not None:
                found.append((start, name, f"{name} reached {_value(frame, name, start):.0%} of the limit"))
    if not found:
        return assumed("no series crossed its threshold in the "
                       f"{search_minutes} minutes before the alert")
    start, name, what = min(found)
    at = _ts(frame, start)
    edge = " It was already bad at the edge of the search window, so it may have started earlier." if start == first else ""
    others = sorted({nm for _, nm, _ in found if nm != name})
    also = f" Also bad: {', '.join(others)}." if others else ""
    minutes = (alert_at - at).total_seconds() / 60
    return OnsetEstimate(at=at, method="data", series=name, minutes_before_alert=round(minutes, 1),
                         detail=f"first bad sample at {at:%H:%M}Z, {minutes:.0f} min before the alert: {what}.{edge}{also}")


# ---------------------------------------------------------------------------
# Scope
# ---------------------------------------------------------------------------


class ScopeSource(Protocol):
    """Splits a service's requests by one label: per value, error ratio before and during, and traffic."""

    def breakdown(self, service: str, svc: ServiceConfig | None, label: str,
                  windows: AnalysisWindows) -> tuple[str, dict[str, tuple[float | None, float | None, float | None]]]:
        """``(query text, {value: (baseline error ratio, incident error ratio, incident rps)})``."""
        ...


def _mean(points: list[tuple[float, float]], start: datetime, end: datetime) -> float | None:
    vals = [v for ts, v in points if start.timestamp() <= ts < end.timestamp() and v == v]
    return sum(vals) / len(vals) if vals else None


class PromScope:
    """Scope from Prometheus: ``sum by (<label>)`` of requests and of failed requests."""

    def __init__(self, prom: Any, step: int = 60) -> None:
        self.prom, self.step = prom, step

    @staticmethod
    def queries(service: str, svc: ServiceConfig | None, label: str) -> tuple[str, str]:
        sel = render("${sel}", service, svc)
        total = f"sum by ({label}) (rate(http_requests_total{{{sel}}}[2m]))"
        errors = f'sum by ({label}) (rate(http_requests_total{{{sel},code=~"{SCOPE_ERROR_CODES}"}}[2m]))'
        return total, errors

    def breakdown(self, service: str, svc: ServiceConfig | None, label: str,
                  windows: AnalysisWindows) -> tuple[str, dict[str, tuple[float | None, float | None, float | None]]]:
        total_q, err_q = self.queries(service, svc, label)
        totals = self.prom.range_labeled(total_q, windows.baseline_start, windows.incident_end, self.step)
        errors = self.prom.range_labeled(err_q, windows.baseline_start, windows.incident_end, self.step)
        err_by = {m.get(label, ""): pts for m, pts in errors}
        out: dict[str, tuple[float | None, float | None, float | None]] = {}
        for m, pts in totals:
            value = m.get(label, "")
            t_b = _mean(pts, windows.baseline_start, windows.baseline_end)
            t_o = _mean(pts, windows.incident_start, windows.incident_end)
            e = err_by.get(value, [])
            e_b = _mean(e, windows.baseline_start, windows.baseline_end) or 0.0
            e_o = _mean(e, windows.incident_start, windows.incident_end) or 0.0
            out[value] = (e_b / t_b if t_b else None, e_o / t_o if t_o else None, t_o)
        return f"{total_q}\n{err_q}", out


class FixtureScope:
    """Scope from a fixture file (demo mode and tests): ``{dimension label: {value: [base, obs, rps]}}``."""

    def __init__(self, data: dict[str, dict[str, list[float | None]]]) -> None:
        self.data = data

    def breakdown(self, service: str, svc: ServiceConfig | None, label: str,
                  windows: AnalysisWindows) -> tuple[str, dict[str, tuple[float | None, float | None, float | None]]]:
        rows = self.data.get(service, {}).get(label)
        if rows is None:
            return f"(demo data) by {label}", {}
        return f"(demo data) by {label}", {k: (v[0], v[1], v[2]) for k, v in rows.items()}


def classify_scope(dimension: str, label: str, query: str,
                   rows: dict[str, tuple[float | None, float | None, float | None]],
                   cfg: TriageConfig) -> ScopeDimension:
    """Affected when the error ratio rose past ``spike_ratio`` times its baseline and at least 1%."""
    if not rows:
        return ScopeDimension(dimension=dimension, label=label, state="unknown", query=query,  # type: ignore[arg-type]
                              reason="no http_requests_total series for this service in the window")
    if set(rows) == {""}:
        return ScopeDimension(dimension=dimension, label=label, state="unknown", query=query,  # type: ignore[arg-type]
                              reason=f"the requests carry no '{label}' label (set triage.scope_labels.{dimension})")
    affected, unaffected, idle = [], [], 0
    for value, (base, obs, rps) in sorted(rows.items()):
        if obs is None or not rps:
            idle += 1
            continue
        hit = obs >= 0.01 and obs >= (base or 0.0) * cfg.spike_ratio
        item = ScopeValue(value=value or "(no value)", baseline_ratio=round(base, 5) if base is not None else None,
                          observed_ratio=round(obs, 5), observed_rps=round(rps, 3), affected=hit)
        (affected if hit else unaffected).append(item)
    affected.sort(key=lambda v: -(v.observed_ratio or 0))
    reason = f"{len(affected)} affected, {len(unaffected)} not affected"
    if idle:
        reason += f", {idle} without traffic in the incident window"
    return ScopeDimension(dimension=dimension, label=label, state="known", reason=reason, query=query,  # type: ignore[arg-type]
                          affected=affected, unaffected=unaffected)


def _service_states(detection: list[CheckResult] | None, services: Iterable[str]) -> dict[str, tuple[SignalState, str]]:
    """Errors and latency for each service, as one fired/quiet/unknown state."""
    out: dict[str, tuple[SignalState, str]] = {}
    for name in services:
        if detection is None:
            out[name] = ("unknown", "detection signals not evaluated")
            continue
        groups = symptom_groups(name, [], detection)
        relevant = [g for g in groups if g.group in ("errors", "latency")]
        fired = [g for g in relevant if g.state == "fired"]
        if fired:
            out[name] = ("fired", "; ".join(f"{g.title}: {g.detail}" for g in fired))
        elif any(g.state == "unknown" for g in relevant):
            g = next(g for g in relevant if g.state == "unknown")
            out[name] = ("unknown", f"{g.title}: {g.detail}")
        else:
            out[name] = ("quiet", "errors and latency within thresholds")
    return out


def build_scope(service: str, svc: ServiceConfig | None, config: Config, windows: AnalysisWindows,
                symptom: Symptom, detection: list[CheckResult] | None, source: ScopeSource | None,
                cfg: TriageConfig, *, labels: dict[str, str] | None = None) -> list[ScopeDimension]:
    """Which services, clusters, endpoints, versions and pods are affected, and which are not."""
    dims: list[ScopeDimension] = []
    # services: this one from its symptom, the others from their own signals
    own = "fired" if any(g.state == "fired" and g.group in ("errors", "latency", "saturation", "canary")
                         for g in symptom.groups) else (
        "unknown" if all(g.state == "unknown" for g in symptom.groups) else "quiet")
    others = _service_states(detection, [s for s in config.services if s != service])
    states = {service: (own, symptom.headline), **others}
    affected = [ScopeValue(value=n, affected=True) for n, (st, _) in states.items() if st == "fired"]
    unaffected = [ScopeValue(value=n) for n, (st, _) in states.items() if st == "quiet"]
    unknown = [n for n, (st, _) in states.items() if st == "unknown"]
    reason = f"{len(affected)} affected, {len(unaffected)} not affected"
    if unknown:
        reason += f", unknown: {', '.join(unknown)}"
    dims.append(ScopeDimension(dimension="services", label="service", state="known" if affected or unaffected else "unknown",
                               reason=reason, affected=affected, unaffected=unaffected,
                               query="errors and latency signals of each configured service"))
    labels = labels or {}
    for dim in SCOPE_DIMENSIONS[1:]:
        label = labels.get(dim, {"clusters": "cluster", "endpoints": "route", "versions": "version", "pods": "pod"}[dim])
        if source is None:
            dims.append(ScopeDimension(dimension=dim, label=label, state="not_connected",  # type: ignore[arg-type]
                                       reason="Prometheus is not configured"))
            continue
        try:
            query, rows = source.breakdown(service, svc, label, windows)
        except (QueryError, OSError, ValueError) as exc:
            dims.append(ScopeDimension(dimension=dim, label=label, state="unknown", reason=f"query failed: {exc}"))  # type: ignore[arg-type]
            continue
        dims.append(classify_scope(dim, label, query, rows, cfg))
    return dims


# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------


def check_dependencies(service: str, svc: ServiceConfig | None, symptom: Symptom,
                       detection: list[CheckResult] | None) -> DependencyReport:
    """Check configured upstream and downstream services; say where the fault starts."""
    down = list(svc.depends_on) if svc else []
    up = list(svc.called_by) if svc else []
    if not down and not up:
        return DependencyReport(conclusion="not_configured",
                                detail=f"no dependencies configured: list them under services.{service}.depends_on "
                                       "(services it calls) and called_by (services that call it)")
    states = _service_states(detection, down + up)
    items = [DependencyStatus(service=n, direction="depends_on", state=states[n][0], detail=states[n][1]) for n in down]
    items += [DependencyStatus(service=n, direction="called_by", state=states[n][0], detail=states[n][1]) for n in up]
    failing_here = any(g.state == "fired" for g in symptom.groups)
    bad_down = [d for d in items if d.direction == "depends_on" and d.state == "fired"]
    unknown_down = [d for d in items if d.direction == "depends_on" and d.state == "unknown"]
    bad_up = [d.service for d in items if d.direction == "called_by" and d.state == "fired"]
    impact = f" Callers failing too (impact, not cause): {', '.join(bad_up)}." if bad_up else ""
    if bad_down:
        names = ", ".join(d.service for d in bad_down)
        return DependencyReport(conclusion="elsewhere", services=items,
                                detail=f"likely starts elsewhere: {names}, which {service} calls, is failing too.{impact}")
    if unknown_down:
        names = ", ".join(d.service for d in unknown_down)
        return DependencyReport(conclusion="unknown", services=items,
                                detail=f"can't say: no data for {names}, which {service} calls.{impact}")
    if not down:
        return DependencyReport(conclusion="unknown", services=items,
                                detail=f"can't say: no services that {service} calls are configured "
                                       f"(services.{service}.depends_on).{impact}")
    if not failing_here:
        return DependencyReport(conclusion="unknown", services=items,
                                detail=f"{service} itself shows no failing signal, and the services it calls are healthy.{impact}")
    return DependencyReport(conclusion="here", services=items,
                            detail=f"starts here: every service {service} calls is healthy "
                                   f"({', '.join(down)}).{impact}")


# ---------------------------------------------------------------------------
# Load and capacity
# ---------------------------------------------------------------------------


def load_report(frame: MetricFrame, w: AnalysisWindows, signals: list[SignalReport], cfg: TriageConfig, *,
                surge_ratio: float = 1.5) -> LoadReport:
    """Separate a traffic surge from a fault: request rate against error ratio, before and during."""
    rps_b = frame.mean(RPS, w.baseline_start, w.baseline_end)
    rps_o = frame.mean(RPS, w.incident_start, w.incident_end)
    peaks = [(n, frame.max(n, w.incident_start, w.incident_end)) for n in (CPU_RATIO, MEM_RATIO)]
    peaks = [(n, v) for n, v in peaks if v is not None]
    sat_name, sat = max(peaks, key=lambda p: p[1]) if peaks else (None, None)
    if rps_b is None or rps_o is None or rps_b <= 0:
        return LoadReport(verdict="unknown", detail="no request-rate samples in both windows, so load can't be judged",
                          baseline_rps=rps_b, observed_rps=rps_o, peak_saturation=sat, saturation_series=sat_name)

    def ratio(start: datetime, end: datetime, rps: float) -> float:
        errs = sum(frame.mean(s, start, end) or 0.0 for s in (AUTH_ERRORS, EDGE_ERRORS))
        return errs / rps if rps else 0.0

    er_b, er_o = ratio(w.baseline_start, w.baseline_end, rps_b), ratio(w.incident_start, w.incident_end, rps_o)
    change = rps_o / rps_b - 1
    surge = rps_o >= rps_b * surge_ratio
    fired = [s.name for s in signals if s.fired]
    fault = bool(fired) or (er_o >= 0.01 and er_o >= er_b * cfg.spike_ratio)
    cap = f" Peak {sat_name} {sat:.0%} of the limit." if sat is not None else " No CPU/memory limit data."
    figures = f"requests {rps_b:.1f} -> {rps_o:.1f} rps ({change:+.0%}), error ratio {er_b:.2%} -> {er_o:.2%}."
    if surge and fault:
        verdict, text = "surge_and_fault", ("Traffic surge and a fault: " + figures +
                                             " Check whether the errors come from capacity (limits, pools) or from a change.")
    elif surge:
        verdict, text = "surge", ("Traffic surge, not a fault: " + figures + " Errors stayed in proportion. Scale, don't roll back.")
    elif fault:
        verdict, text = "fault", ("Fault, not load: " + figures + f" Traffic stayed within {surge_ratio:g}x of the baseline.")
    else:
        verdict, text = "neither", "No surge and no fault in the metrics: " + figures
    return LoadReport(verdict=verdict, detail=text + cap, baseline_rps=round(rps_b, 3), observed_rps=round(rps_o, 3),  # type: ignore[arg-type]
                      baseline_error_ratio=round(er_b, 5), observed_error_ratio=round(er_o, 5),
                      peak_saturation=round(sat, 4) if sat is not None else None, saturation_series=sat_name)


# ---------------------------------------------------------------------------
# Past incidents
# ---------------------------------------------------------------------------


def _fix_of(store: IncidentStore, incident_id: str, bundle: EvidenceBundle | None) -> str:
    """What fixed an earlier incident: a mitigation that recovered, else the resolve note."""
    recovered = [m for m in store.mitigations(incident_id) if m.mode == "recovery" and m.recovery == "Recovered"]
    done = [m for m in store.mitigations(incident_id) if m.mode == "executed" and m.exit_code == 0]
    if done:
        m = done[-1]
        tail = " and the service recovered" if recovered else ""
        return f"ran `{m.command}`{tail} (by {m.operator or 'someone'})"
    for e in reversed(store.timeline(incident_id, include_hidden=False)):
        if e.kind == "resolved":
            return e.display_text
    if bundle and bundle.likely_change_id:
        return f"no fix recorded; triage named {bundle.likely_change_id}"
    return "no fix recorded"


def similar_incidents(store: IncidentStore, incident_id: str, bundle: EvidenceBundle, *,
                      limit: int = 5, scan: int = 200, minimum: float = 0.4) -> list[PastIncident]:
    """Earlier incidents that look like this one.

    Similarity: same service 0.4, same failure class 0.3, shared fired signal groups up
    to 0.2 (overlap of the sets), same kind of likely change 0.1. Only earlier incidents
    scoring at least ``minimum`` are listed, best first.
    """
    inc = bundle.incident
    me_class = primary_failure_class(bundle)
    me_groups = {g.group for g in (bundle.symptom.groups if bundle.symptom else []) if g.state == "fired"}
    me_kind = bundle.likely.change.kind if bundle.likely else None
    out: list[PastIncident] = []
    for rec in store.list_incidents(limit=scan):
        if rec.id == incident_id or rec.incident.started_at >= inc.started_at:
            continue
        past = store.latest_evidence(rec.id)
        score, matched = 0.0, []
        if rec.service == inc.service:
            score += 0.4
            matched.append("same service")
        if past is not None:
            cls = primary_failure_class(past)
            if cls == me_class and cls.value != "unknown":
                score += 0.3
                matched.append(f"same failure class ({cls.value})")
            groups = {g.group for g in (past.symptom.groups if past.symptom else []) if g.state == "fired"}
            if not groups:
                groups = {CHECK_GROUP[s.name] for s in past.signals if s.fired and s.name in CHECK_GROUP}
            if me_groups and groups:
                overlap = len(me_groups & groups) / len(me_groups | groups)
                if overlap:
                    score += 0.2 * overlap
                    matched.append("same failing signals: " + ", ".join(sorted(me_groups & groups)))
            if me_kind and past.likely and past.likely.change.kind == me_kind:
                score += 0.1
                matched.append(f"same kind of change ({me_kind.value})")
        if score < minimum:
            continue
        out.append(PastIncident(incident_id=rec.id, service=rec.service, started_at=rec.incident.started_at,
                                similarity=round(score, 2), matched=matched, fix=_fix_of(store, rec.id, past),
                                verdict=past.verdict_text if past else None))
    out.sort(key=lambda p: (-p.similarity, -p.started_at.timestamp()))
    return out[:limit]


# ---------------------------------------------------------------------------
# Verdict
# ---------------------------------------------------------------------------


def confirm_command(bundle: EvidenceBundle) -> str:
    """A read-only command to confirm the verdict (chosen in Python, never by the LLM)."""
    cmd = verification_command(bundle, primary_failure_class(bundle))
    if not is_read_only_command(cmd):  # pragma: no cover - the templates are read-only
        cmd = f"kubectl get events -n {bundle.incident.namespace} --sort-by=.lastTimestamp"
    return cmd


def verdict_detail(bundle: EvidenceBundle) -> VerdictDetail:
    """Evidence for and against the verdict, what couldn't be checked, and how to confirm it."""
    pro: list[str] = []
    con: list[str] = []
    gaps: list[str] = []
    likely = bundle.likely
    fired = [s for s in bundle.signals if s.fired]
    if likely:
        pro.append(f"{likely.change.id} scores {likely.score:.2f}: " + "; ".join(likely.reasons))
        pro += [f"{s.name} fired: {s.detail}" for s in fired if s.failure_class == likely.matched_class]
        con += [f"{s.name} also fired, which {likely.change.kind.value} changes don't usually explain: {s.detail}"
                for s in fired if s.failure_class != likely.matched_class]
        runner = next((c for c in bundle.candidates if c.change.id != likely.change.id), None)
        if runner and likely.score - runner.score < 0.1:
            con.append(f"{runner.change.id} scores close behind ({runner.score:.2f})")
    else:
        pro += list(bundle.verdict_reasons[:1])
        pro += [f"{s.name} fired: {s.detail}" for s in fired]
        if bundle.candidates:
            top = bundle.candidates[0]
            con.append(f"closest change {top.change.id} scores {top.score:.2f}: " + "; ".join(top.reasons))
    versions = next((d for d in bundle.scope if d.dimension == "versions" and d.state == "known"), None)
    if likely and likely.change.kind.value == "deploy" and versions and versions.affected:
        hit = ", ".join(v.value for v in versions.affected)
        if versions.unaffected:
            pro.append(f"versions: only {hit} fail; {', '.join(v.value for v in versions.unaffected)} do not")
        elif len(versions.affected) > 1:
            con.append(f"versions: every version fails ({hit}), which one deploy rarely explains")
    if bundle.onset:
        (pro if bundle.onset.method == "data" else gaps).append(f"onset: {bundle.onset.detail}")
    if bundle.dependencies:
        d = bundle.dependencies
        if d.conclusion == "here":
            pro.append(f"dependencies: {d.detail}")
        elif d.conclusion == "elsewhere":
            con.append(f"dependencies: {d.detail}")
        else:
            gaps.append(f"dependencies: {d.detail}")
    if bundle.capacity:
        if bundle.capacity.verdict == "surge":
            con.append(f"load: {bundle.capacity.detail}")
        elif bundle.capacity.verdict in ("fault", "surge_and_fault"):
            pro.append(f"load: {bundle.capacity.detail}")
        elif bundle.capacity.verdict == "unknown":
            gaps.append(f"load: {bundle.capacity.detail}")
    if bundle.logs and bundle.logs.state == "fired":
        new = [p for p in bundle.logs.patterns if p.baseline_count == 0]
        pro.append(f"logs: {bundle.logs.reason}" + (f"; {len(new)} new error pattern(s)" if new else ""))
    context: list[str] = [f"{later.id} came after the symptoms began, so it can't be the cause"
                          for later in bundle.later_changes]
    context += [f"{r.change_id} ruled out by {r.by}: {r.reason}" for r in bundle.ruled_out]
    for f in bundle.findings:
        about = f" (about {f.change_id})" if f.change_id else ""
        text = f"finding by {f.by}{about}: {f.text}"
        {"supports": pro, "contradicts": con}.get(f.stance, context).append(text)
    for s in bundle.signals:
        if s.unknown:
            gaps.append(f"{s.name}: {s.detail}")
    if bundle.symptom:
        gaps += [f"{g.title}: {g.detail}" for g in bundle.symptom.groups if g.state == "unknown"]
    gaps += [f"scope by {d.dimension}: {d.reason}" for d in bundle.scope if d.state != "known"]
    if bundle.logs is None:
        gaps.append("logs: Loki is not configured")
    elif bundle.logs.state == "unknown":
        gaps.append(f"logs: {bundle.logs.reason}")
    if bundle.traces is None:
        gaps.append("traces: Tempo is not configured")
    elif bundle.traces.state == "unknown":
        gaps.append(f"traces: {bundle.traces.reason}")
    return VerdictDetail(evidence_for=pro, evidence_against=con, not_checked=gaps, context=context,
                         confirm_command=confirm_command(bundle))


def load_fixture_scope(path: Any) -> FixtureScope:
    """A :class:`FixtureScope` from a JSON file."""
    return FixtureScope(json.loads(path.read_text()))
