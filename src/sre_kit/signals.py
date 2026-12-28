"""Detection signals: nine groups of checks, evaluated in Python over PromQL results.

Every check returns exactly one state:

* ``firing``: past the fire threshold (page-worthy)
* ``warning``: past the warn threshold (ticket-worthy)
* ``healthy``: data is present, fresh and inside the thresholds
* ``unknown``: the check is configured but data is missing, stale or the query failed;
  the reason says which. Unknown is never shown as healthy.
* ``not_configured``: the integration or setting this check needs is not set up; the
  ``how_to_connect`` text says what to add.

Thresholds and the math live here and in PromQL. The LLM is never involved.
Queries are templates: ``${sel}`` (the service's label matchers), ``${service}``,
``${namespace}``, ``${le}`` (latency bucket), ``${targets}`` (probe instance regex),
``${window}``. A service can override any query with ``services.<name>.queries.<check id>``.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from string import Template
from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field

from sre_kit.adapters.prometheus import QueryError
from sre_kit.config import BurnRateRule, Config, ServiceConfig
from sre_kit.models import Severity, utcnow

CheckState = Literal["firing", "warning", "healthy", "unknown", "not_configured"]
STATE_RANK: dict[str, int] = {"firing": 4, "warning": 3, "unknown": 2, "healthy": 1, "not_configured": 0}
STATE_TEXT = {"firing": "Firing", "warning": "Warning", "healthy": "Healthy", "unknown": "Unknown",
              "not_configured": "Not configured"}

GROUPS: list[tuple[str, str]] = [
    ("errors", "Errors"),
    ("latency", "Latency"),
    ("traffic", "Traffic"),
    ("saturation", "Saturation"),
    ("canary", "Canary"),
    ("telemetry", "Telemetry"),
    ("logs_traces", "Logs and traces"),
    ("probes", "Probes"),
    ("control_plane", "Control plane"),
]
GROUP_TITLES = dict(GROUPS)
CLUSTER = "(cluster)"

HOW_TO_CONNECT = {
    "prometheus": "Set prometheus.url in sre-kit.yaml (or SRE_KIT_PROMETHEUS_URL), then run `sre-kit doctor`.",
    "loki": "Set loki.url (or SRE_KIT_LOKI_URL). deploy/detection-pack has a Loki + collector component.",
    "tempo": "Set tempo.url (or SRE_KIT_TEMPO_URL). deploy/detection-pack has a Tempo component.",
    "argocd": ("Set argocd.url and $SRE_KIT_ARGOCD_TOKEN (read-only token) to poll Argo CD, or point an Argo CD "
               "notification at POST /webhook/argocd with the webhook token. List the apps under services.<name>.argocd_apps."),
    "probes": "List URLs under services.<name>.probe_targets and scrape blackbox-exporter (deploy/detection-pack/blackbox).",
    "canary": "List Argo Rollouts under services.<name>.rollouts (or set canary: true) and label canary/stable series with track=.",
    "pool": "Add services.<name>.queries.saturation.pool with a PromQL ratio of pool connections in use (0-1).",
    "services": "Add the service under services: in sre-kit.yaml.",
}


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


class CheckResult(BaseModel):
    """One check for one service (or the cluster)."""

    group: str
    check: str  # check id, "<group>.<name>"
    title: str
    service: str
    state: CheckState
    value: float | None = None
    warn: float | None = None
    fire: float | None = None
    direction: Literal["above", "below"] = "above"
    unit: str = ""
    reason: str = ""
    query: str = ""
    source: str = "prometheus"
    how_to_connect: str | None = None
    #: key into HOW_TO_CONNECT (set with how_to_connect)
    connect_key: str | None = None
    trend: list[float | None] = Field(default_factory=list)
    data_age_seconds: float | None = None
    evaluated_at: datetime = Field(default_factory=utcnow)

    @property
    def state_text(self) -> str:
        return STATE_TEXT[self.state]

    def value_text(self) -> str:
        return format_value(self.value, self.unit)

    def threshold_text(self) -> str:
        if self.unit == "count":
            op = "≥" if self.direction == "above" else "≤"
        else:
            op = ">" if self.direction == "above" else "<"
        parts = []
        if self.warn is not None:
            parts.append(f"warn {op} {format_value(self.warn, self.unit)}")
        if self.fire is not None:
            parts.append(f"fire {op} {format_value(self.fire, self.unit)}")
        return ", ".join(parts)


class GroupStatus(BaseModel):
    """One Detection tile: the worst state of its checks, and where."""

    group: str
    title: str
    state: CheckState
    worst_service: str | None = None
    worst: CheckResult | None = None
    checks: list[CheckResult] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)


def format_value(v: float | None, unit: str) -> str:
    if v is None:
        return "no data"
    if math.isinf(v):
        return "∞"
    if unit == "%":
        return f"{v * 100:.2f}%" if abs(v) < 0.1 else f"{v * 100:.1f}%"
    if unit == "x":
        return f"{v:.1f}x"
    if unit == "s":
        if v >= 120:
            return f"{v / 60:.0f} min"
        return f"{v * 1000:.0f} ms" if v < 1 else f"{v:.2f} s"
    if unit == "days":
        return f"{v:.1f} days"
    if unit == "rps":
        return f"{v:.2f}/s"
    if unit == "count":
        return f"{v:.0f}"
    return f"{v:.3g}"


def worst(results: Iterable[CheckResult]) -> CheckResult | None:
    """Worst result: highest state rank, then furthest past its threshold."""
    def key(r: CheckResult) -> tuple[int, float]:
        severity = 0.0
        if r.value is not None and not math.isnan(r.value):
            limit = r.fire if r.fire is not None else r.warn
            if limit:
                severity = r.value / limit if r.direction == "above" else (limit / r.value if r.value else math.inf)
        return STATE_RANK[r.state], severity
    rs = list(results)
    return max(rs, key=key) if rs else None


def summarize(results: list[CheckResult]) -> list[GroupStatus]:
    """One GroupStatus per group, in display order (a group with no checks is Not configured)."""
    out: list[GroupStatus] = []
    for key, title in GROUPS:
        checks = [r for r in results if r.group == key]
        w = worst(checks)
        counts: dict[str, int] = {}
        for r in checks:
            counts[r.state] = counts.get(r.state, 0) + 1
        out.append(GroupStatus(group=key, title=title, state=w.state if w else "not_configured",
                               worst_service=w.service if w and w.state != "not_configured" else None,
                               worst=w, checks=checks, counts=counts))
    return out


# ---------------------------------------------------------------------------
# Check definitions
# ---------------------------------------------------------------------------

Series = list[tuple[float, float]]


@dataclass
class Check:
    """A check: one or more PromQL parts combined into a value, compared to thresholds."""

    group: str
    name: str
    title: str
    parts: dict[str, str]  # part name -> PromQL template
    warn: float | None
    fire: float | None
    unit: str = ""
    direction: Literal["above", "below"] = "above"
    scope: Literal["service", "cluster"] = "service"
    #: combine part values into the check value (default: the single part)
    combine: Callable[[dict[str, float]], float] | None = None
    #: parts that may be missing without making the check unknown (passed to combine/judge as NaN)
    optional: frozenset[str] = frozenset()
    #: what an empty result means when Prometheus answered: unknown (default), healthy, or firing
    empty: Literal["unknown", "healthy", "firing"] = "unknown"
    empty_reason: str = "no data for this query"
    #: optional state override: (value, parts, service config) -> (state, reason) or None
    judge: Callable[[float, dict[str, float], ServiceConfig | None], tuple[CheckState, str] | None] | None = None
    #: why this check isn't configured for a service, or None when it is
    needs: Callable[[Config, str, ServiceConfig | None], str | None] | None = None
    needs_hint: str = "prometheus"
    source: str = "prometheus"
    explain: str = ""

    @property
    def id(self) -> str:
        return f"{self.group}.{self.name}"


def _ratio(a: str, b: str) -> Callable[[dict[str, float]], float]:
    def f(v: dict[str, float]) -> float:
        if v[b] == 0 or math.isnan(v[b]):
            return math.nan
        return v[a] / v[b]
    return f


def _min_of(*names: str) -> Callable[[dict[str, float]], float]:
    return lambda v: min(v[n] for n in names)


_REQ = 'http_requests_total{${sel}}'
_ERR = 'http_requests_total{${sel},code=~"5.."}'
_BUCKET = 'http_request_duration_seconds_bucket{${sel}}'


def _err_ratio(window: str) -> str:
    return (f'(sum(rate({_ERR}[{window}])) or 0 * sum(rate({_REQ}[{window}])))'
            f' / sum(rate({_REQ}[{window}]))')


def _slow_ratio(window: str) -> str:
    return (f'1 - (sum(rate(http_request_duration_seconds_bucket{{${{sel}},le="${{le}}"}}[{window}]))'
            f' / sum(rate(http_request_duration_seconds_count{{${{sel}}}}[{window}])))')


def _quantile(q: float, track: str | None = None, window: str = "5m") -> str:
    sel = "${sel}" + (f',track="{track}"' if track else "")
    return f'histogram_quantile({q}, sum by (le) (rate(http_request_duration_seconds_bucket{{{sel}}}[{window}])))'


def _need_canary(config: Config, service: str, svc: ServiceConfig | None) -> str | None:
    if svc is None:
        return "service is not in the config"
    if svc.canary is False or (svc.canary is None and not svc.rollouts):
        return "no canary for this service (no Argo Rollouts listed)"
    return None


def _need_probes(config: Config, service: str, svc: ServiceConfig | None) -> str | None:
    return None if svc and svc.probe_targets else "no probe targets listed for this service"


def _need_pool(config: Config, service: str, svc: ServiceConfig | None) -> str | None:
    return None if svc and "saturation.pool" in svc.queries else "no connection-pool query for this service"


def _traffic_judge(kind: str) -> Callable[[float, dict[str, float], ServiceConfig | None], tuple[CheckState, str] | None]:
    """CPU/memory near the limit: Firing when traffic is flat (a regression), Warning when traffic grew (load)."""
    def judge(value: float, parts: dict[str, float], svc: ServiceConfig | None) -> tuple[CheckState, str] | None:
        now, base = parts.get("rps_now"), parts.get("rps_base")
        if value < 0.95:
            return None
        if now is None or base is None or math.isnan(now) or math.isnan(base) or base == 0:
            return "firing", f"{kind} at {value:.0%} of limit; traffic unknown, so load can't be ruled out"
        change = now / base - 1
        if abs(change) <= 0.10:
            return "firing", f"{kind} at {value:.0%} of limit with flat traffic ({change:+.0%}): likely a regression"
        return "warning", f"{kind} at {value:.0%} of limit with traffic {change:+.0%}: likely load, check capacity"
    return judge


def _canary_err_judge(value: float, parts: dict[str, float], svc: ServiceConfig | None) -> tuple[CheckState, str] | None:
    canary = parts.get("canary", math.nan)
    if not math.isnan(canary) and canary < 0.01 and value >= 2:
        return "healthy", f"canary error ratio {canary:.2%} is below the 1% floor"
    return None


def burn_checks(group: str, ratio: Callable[[str], str], slo_attr: str, rules: list[BurnRateRule],
                label: str) -> list[Check]:
    """One multi-window burn-rate check per configured rule (page rules fire, ticket rules warn)."""
    out: list[Check] = []
    for rule in rules:
        long_w, short_w = rule.long_window or "1h", rule.short_window or "5m"
        page = rule.severity is Severity.PAGE
        out.append(Check(
            group=group, name=f"burn_{long_w}_{short_w}",
            title=f"{label} burn rate {long_w}/{short_w} ({'page' if page else 'ticket'} at {rule.burn_rate:g}x)",
            parts={"long": f"({ratio(long_w)}) / ${{budget_{slo_attr}}}",
                   "short": f"({ratio(short_w)}) / ${{budget_{slo_attr}}}"},
            combine=_min_of("long", "short"),
            warn=rule.burn_rate if not page else None, fire=rule.burn_rate if page else None, unit="x",
            empty_reason="no requests in the window (ratio undefined); see Traffic",
            explain=f"Both the {long_w} and {short_w} windows must burn the error budget faster than {rule.burn_rate:g}x."))
    return out


def default_checks(config: Config) -> list[Check]:
    """Every check, built from the config's burn-rate rules and signal settings."""
    rules = config.alert_mapping.burn_rate_rules
    st = config.signals
    ksm_guard = '0 * max(kube_pod_info{namespace="${namespace}"})'
    otel_guard = 'on() (count({__name__=~"otelcol_process_uptime(_seconds_total)?"}) > 0)'

    def otel(kind: str, unit_name: str) -> Check:
        names = [f"otelcol_exporter_send_failed_{unit_name}", f"otelcol_receiver_refused_{unit_name}",
                 f"otelcol_processor_dropped_{unit_name}"]
        terms = " + ".join(f'(sum(rate({{__name__=~"{n}(_total)?"}}[5m])) or vector(0))' for n in names)
        return Check("telemetry", f"otel_{kind}", f"OTel Collector {kind}: refused, dropped or failed exports",
                     {"v": f"(({terms}) and {otel_guard})"}, warn=0.0, fire=10.0, unit="rps", scope="cluster",
                     empty_reason="no OTel Collector metrics found (collector not scraped?)",
                     explain=f"Refused + dropped + failed {kind} items per second across collectors.")

    checks: list[Check] = [
        # Errors
        *burn_checks("errors", _err_ratio, "errors", rules, "Error"),
        Check("errors", "http_5xx", "HTTP 5xx ratio (5m)", {"v": _err_ratio("5m")}, warn=0.01, fire=0.05, unit="%",
              empty_reason="no requests in the last 5 minutes (ratio undefined); see Traffic"),
        # Latency (bucket counts include slow 200s)
        *burn_checks("latency", _slow_ratio, "latency", rules, "Latency"),
        Check("latency", "p95", "p95 latency (5m)", {"v": _quantile(0.95)}, warn=None, fire=None, unit="s",
              empty_reason="no latency histogram for this service"),
        Check("latency", "p99", "p99 latency (5m)", {"v": _quantile(0.99)}, warn=None, fire=None, unit="s",
              empty_reason="no latency histogram for this service"),
        # Traffic (independent of error ratios)
        Check("traffic", "drop", "Traffic vs the previous hour",
              {"v": f'sum(rate({_REQ}[5m])) / sum(rate({_REQ}[1h] offset 5m))'},
              warn=0.5, fire=0.2, unit="%", direction="below",
              empty_reason="no request series (see the absent check)",
              explain="Current 5m request rate as a share of the previous hour's average."),
        Check("traffic", "absent", "Request series present", {"v": f"absent({_REQ})"}, warn=None, fire=0.5,
              unit="count", empty="healthy",
              judge=lambda v, p, s: ("firing", "no request series at all for this service (absent)") if v >= 1 else None,
              explain="absent() returns 1 when the service reports no request series at all."),
        # Saturation
        Check("saturation", "cpu", "CPU vs limit, against traffic", {
            "v": ('max(sum by (namespace,pod,container) (rate(container_cpu_usage_seconds_total'
                  '{namespace="${namespace}",container="${service}"}[5m])) / on (namespace,pod,container) '
                  'max by (namespace,pod,container) (kube_pod_container_resource_limits'
                  '{namespace="${namespace}",container="${service}",resource="cpu"}))'),
            "rps_now": f"sum(rate({_REQ}[5m]))", "rps_base": f"sum(rate({_REQ}[30m] offset 5m))"},
            combine=lambda v: v["v"], warn=0.8, fire=0.95, unit="%", judge=_traffic_judge("CPU"),
            optional=frozenset({"rps_now", "rps_base"}),
            empty_reason="no CPU usage or CPU limit series (cAdvisor + kube-state-metrics needed; is a limit set?)"),
        Check("saturation", "memory", "Memory vs limit, against traffic", {
            "v": ('max(max by (namespace,pod,container) (container_memory_working_set_bytes'
                  '{namespace="${namespace}",container="${service}"}) / on (namespace,pod,container) '
                  'max by (namespace,pod,container) (kube_pod_container_resource_limits'
                  '{namespace="${namespace}",container="${service}",resource="memory"}))'),
            "rps_now": f"sum(rate({_REQ}[5m]))", "rps_base": f"sum(rate({_REQ}[30m] offset 5m))"},
            combine=lambda v: v["v"], warn=0.8, fire=0.95, unit="%", judge=_traffic_judge("memory"),
            optional=frozenset({"rps_now", "rps_base"}),
            empty_reason="no memory usage or memory limit series (cAdvisor + kube-state-metrics needed)"),
        Check("saturation", "pool", "Connection pool in use", {"v": ""}, warn=0.8, fire=0.95, unit="%",
              needs=_need_pool, needs_hint="pool"),
        Check("saturation", "oomkills", "OOMKills (15m)", {"v": (
            'sum((increase(kube_pod_container_status_restarts_total{namespace="${namespace}",container="${service}"}[15m]) > 0)'
            ' * on (namespace,pod,container) group_left max by (namespace,pod,container) '
            '(kube_pod_container_status_last_terminated_reason{namespace="${namespace}",container="${service}",reason="OOMKilled"}))'
            f' or {ksm_guard}')}, warn=1, fire=3, unit="count",
            empty_reason="no kube-state-metrics series for the namespace"),
        Check("saturation", "crashloop", "Containers in CrashLoopBackOff", {"v": (
            'sum(kube_pod_container_status_waiting_reason{namespace="${namespace}",container="${service}",reason="CrashLoopBackOff"})'
            f' or {ksm_guard}')}, warn=None, fire=1, unit="count",
            empty_reason="no kube-state-metrics series for the namespace"),
        Check("saturation", "not_ready", "Pods NotReady", {"v": (
            'sum(kube_pod_status_ready{namespace="${namespace}",pod=~"${service}-.*",condition="false"})'
            f' or {ksm_guard}')}, warn=1, fire=None, unit="count",
            empty_reason="no kube-state-metrics series for the namespace"),
        Check("saturation", "nodes_not_ready", "Nodes NotReady", {"v": (
            'count(kube_node_status_condition{condition="Ready",status="true"} == 0) or 0 * count(kube_node_info)')},
            warn=None, fire=1, unit="count", scope="cluster", empty_reason="no kube-state-metrics node series"),
        Check("saturation", "disk_space", "Node disk space used", {"v": (
            'max(1 - node_filesystem_avail_bytes{fstype!~"tmpfs|overlay|squashfs"}'
            ' / node_filesystem_size_bytes{fstype!~"tmpfs|overlay|squashfs"})')},
            warn=0.8, fire=0.9, unit="%", scope="cluster", empty_reason="no node-exporter filesystem series"),
        Check("saturation", "disk_io", "Node disk busy (I/O time)", {"v": "max(rate(node_disk_io_time_seconds_total[5m]))"},
              warn=0.8, fire=0.95, unit="%", scope="cluster", empty_reason="no node-exporter disk series"),
        # Canary
        Check("canary", "error_ratio", "Canary vs stable error ratio", {
            "canary": ('(sum(rate(http_requests_total{${sel},track="canary",code=~"5.."}[5m])) or 0 * '
                       'sum(rate(http_requests_total{${sel},track="canary"}[5m]))) / sum(rate(http_requests_total{${sel},track="canary"}[5m]))'),
            "stable": ('(sum(rate(http_requests_total{${sel},track="stable",code=~"5.."}[5m])) or 0 * '
                       'sum(rate(http_requests_total{${sel},track="stable"}[5m]))) / sum(rate(http_requests_total{${sel},track="stable"}[5m]))')},
            combine=lambda v: v["canary"] / max(v["stable"], 0.001), warn=2, fire=3, unit="x",
            judge=_canary_err_judge, needs=_need_canary, needs_hint="canary",
            empty_reason="no canary traffic right now (no rollout in progress?)",
            explain="Canary error ratio divided by stable (floor 0.1%); a canary under 1% errors is never flagged."),
        Check("canary", "p95_ratio", "Canary vs stable p95 latency", {
            "canary": _quantile(0.95, "canary"), "stable": _quantile(0.95, "stable")},
            combine=_ratio("canary", "stable"), warn=1.5, fire=2, unit="x", needs=_need_canary, needs_hint="canary",
            empty_reason="no canary latency histogram right now (no rollout in progress?)"),
        Check("canary", "p99_ratio", "Canary vs stable p99 latency", {
            "canary": _quantile(0.99, "canary"), "stable": _quantile(0.99, "stable")},
            combine=_ratio("canary", "stable"), warn=1.5, fire=2, unit="x", needs=_need_canary, needs_hint="canary",
            empty_reason="no canary latency histogram right now (no rollout in progress?)"),
        # Telemetry
        Check("telemetry", "scrape_down", "Scrape targets down", {"v": "1 - avg(up{${sel}})"}, warn=0.0, fire=0.999,
              unit="%", empty="firing",
              empty_reason="no scrape target matches this service: the target is missing or the selector is wrong"),
        Check("telemetry", "stale", "Age of the newest request sample", {"v": f"time() - max(timestamp({_REQ}))"},
              warn=120, fire=600, unit="s", empty_reason="no request series to measure"),
        otel("metrics", "metric_points"),
        otel("logs", "log_records"),
        otel("traces", "spans"),
        # Logs and traces (non-Prometheus sources, evaluated separately)
        Check("logs_traces", "error_logs", "Error log lines vs the previous hour", {}, warn=2, fire=5, unit="x",
              source="loki", needs_hint="loki", explain="Error lines in the last 5m vs the hourly average (at least 10 lines)."),
        Check("logs_traces", "failed_traces", "Failed traces (15m)", {}, warn=5, fire=20, unit="count", source="tempo",
              needs_hint="tempo"),
        # Probes
        Check("probes", "success", "Blackbox probe success (5m)",
              {"v": "min(avg_over_time(probe_success{instance=~`${targets}`}[5m]))"},
              warn=0.99, fire=0.8, unit="%", direction="below", needs=_need_probes, needs_hint="probes",
              empty_reason="no probe_success series for these targets (is blackbox-exporter scraping them?)"),
        Check("probes", "latency", "Probe duration", {"v": "max(probe_duration_seconds{instance=~`${targets}`})"},
              warn=1.0, fire=3.0, unit="s", needs=_need_probes, needs_hint="probes",
              empty_reason="no probe_duration_seconds series for these targets"),
        Check("probes", "tls_expiry", "TLS certificate expiry",
              {"v": "min(probe_ssl_earliest_cert_expiry{instance=~`${targets}`} - time()) / 86400"},
              warn=st.tls_ticket_days, fire=st.tls_page_days, unit="days", direction="below",
              needs=_need_probes, needs_hint="probes",
              empty_reason="no TLS expiry series (plain-HTTP targets, or the probe failed)"),
        # Control plane (Argo CD API / webhook, evaluated separately)
        Check("control_plane", "out_of_sync", "Argo CD apps OutOfSync (past the grace period)", {}, warn=1, fire=None,
              unit="count", source="argocd", needs_hint="argocd"),
        Check("control_plane", "degraded", "Argo CD apps Degraded or Missing", {}, warn=None, fire=1, unit="count",
              source="argocd", needs_hint="argocd"),
        Check("control_plane", "sync_failed", "Argo CD failed syncs", {}, warn=None, fire=1, unit="count",
              source="argocd", needs_hint="argocd"),
    ]
    return checks


def latency_thresholds(svc: ServiceConfig | None, name: str) -> tuple[float, float]:
    t = svc.latency_threshold_seconds if svc else 0.5
    return (t, 2 * t) if name == "p95" else (2 * t, 4 * t)


def thresholds_for(check: Check, config: Config, svc: ServiceConfig | None) -> tuple[float | None, float | None]:
    warn, fire = check.warn, check.fire
    if check.group == "latency" and check.name in ("p95", "p99"):
        warn, fire = latency_thresholds(svc, check.name)
    for override in (config.signals.thresholds.get(check.id), svc.thresholds.get(check.id) if svc else None):
        if override:
            warn = override.warn if override.warn is not None else warn
            fire = override.fire if override.fire is not None else fire
    return warn, fire


def judge(value: float, warn: float | None, fire: float | None, direction: str, *,
          inclusive: bool = False) -> CheckState:
    """Compare a value to thresholds. Counts are inclusive ("fire at 1" means one is enough)."""
    def past(limit: float | None) -> bool:
        if limit is None:
            return False
        if inclusive:
            return value >= limit if direction == "above" else value <= limit
        return value > limit if direction == "above" else value < limit
    if past(fire):
        return "firing"
    if past(warn):
        return "warning"
    return "healthy"


def _fmt_le(v: float) -> str:
    return f"{v:g}"


def render(template: str, service: str, svc: ServiceConfig | None) -> str:
    """Substitute the template variables for one service (config values are trusted)."""
    sel = (svc.selector if svc and svc.selector else f'service="{service}"')
    slo = svc.slo_target if svc else 0.999
    lat_slo = svc.latency_slo_target if svc else 0.99
    targets = "|".join(re.escape(t) for t in (svc.probe_targets if svc else [])) or "^$"
    return Template(template).safe_substitute(
        sel=sel, service=service, namespace=svc.namespace if svc else "default",
        le=_fmt_le(svc.latency_threshold_seconds if svc else 0.5), targets=targets,
        budget_errors=repr(round(1 - slo, 10)), budget_latency=repr(round(1 - lat_slo, 10)))


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


class RangeQuerier(Protocol):
    def range(self, promql: str, start: datetime, end: datetime, step: int) -> list[Series]: ...


class SideSource(Protocol):
    """Non-Prometheus sources (Loki, Tempo, Argo CD) return a ready result or None."""

    def evaluate(self, check: Check, service: str, svc: ServiceConfig | None, now: datetime) -> CheckResult | None: ...


def _reduce(series: list[Series], direction: str) -> Series:
    """Collapse several series into one: the worst point per timestamp."""
    if not series:
        return []
    if len(series) == 1:
        return series[0]
    by_ts: dict[float, list[float]] = {}
    for s in series:
        for ts, v in s:
            by_ts.setdefault(ts, []).append(v)
    pick = max if direction == "above" else min
    return sorted((ts, pick(vs)) for ts, vs in by_ts.items())


@dataclass
class SignalEvaluator:
    """Evaluate every check for every configured service, plus cluster-wide checks."""

    config: Config
    prom: RangeQuerier | None
    side: dict[str, SideSource] = field(default_factory=dict)
    checks: list[Check] | None = None

    def all_checks(self) -> list[Check]:
        return self.checks if self.checks is not None else default_checks(self.config)

    def targets(self) -> list[tuple[str, ServiceConfig | None]]:
        return list(self.config.services.items())

    def evaluate(self, now: datetime | None = None, *, groups: set[str] | None = None) -> list[CheckResult]:
        now = now or utcnow()
        out: list[CheckResult] = []
        for check in self.all_checks():
            if groups and check.group not in groups:
                continue
            if check.scope == "cluster":
                out.append(self.evaluate_one(check, CLUSTER, None, now))
                continue
            if not self.config.services:
                out.append(self._base(check, "(no services)", None, now, "not_configured",
                                      "no services in the config", hint="services"))
                continue
            for name, svc in self.targets():
                out.append(self.evaluate_one(check, name, svc, now))
        return out

    def _base(self, check: Check, service: str, svc: ServiceConfig | None, now: datetime, state: CheckState,
              reason: str, *, hint: str | None = None, query: str = "") -> CheckResult:
        warn, fire = thresholds_for(check, self.config, svc)
        return CheckResult(group=check.group, check=check.id, title=check.title, service=service, state=state,
                           warn=warn, fire=fire, direction=check.direction, unit=check.unit, reason=reason,
                           query=query, source=check.source, evaluated_at=now,
                           how_to_connect=HOW_TO_CONNECT.get(hint or check.needs_hint) if state == "not_configured" else None,
                           connect_key=(hint or check.needs_hint) if state == "not_configured" else None)

    def evaluate_one(self, check: Check, service: str, svc: ServiceConfig | None, now: datetime) -> CheckResult:
        if check.id in self.config.signals.disabled:
            return self._base(check, service, svc, now, "not_configured", "turned off in the config (signals.disabled)")
        if check.needs:
            missing = check.needs(self.config, service, svc)
            if missing:
                return self._base(check, service, svc, now, "not_configured", missing)
        if check.source != "prometheus":
            side = self.side.get(check.source)
            result = side.evaluate(check, service, svc, now) if side else None
            if result is None:
                return self._base(check, service, svc, now, "not_configured", f"{check.source} is not configured")
            return result
        if self.prom is None:
            return self._base(check, service, svc, now, "not_configured", "Prometheus is not configured")
        parts = dict(check.parts)
        if svc:
            for part in parts:
                override = svc.queries.get(check.id if len(parts) == 1 else f"{check.id}.{part}")
                if override:
                    parts[part] = override
        rendered = {k: render(v, service, svc) for k, v in parts.items()}
        query_text = "\n".join(rendered.values()) if len(rendered) > 1 else next(iter(rendered.values()), "")
        st = self.config.signals
        start, step = now - timedelta(minutes=st.trend_minutes), st.step_seconds
        fetched: dict[str, Series] = {}
        for k, q in rendered.items():
            try:
                fetched[k] = _reduce(self.prom.range(q, start, now, step), check.direction)
            except QueryError as exc:
                return self._base(check, service, svc, now, "unknown", str(exc), query=query_text)
        trend = self._combine_trend(check, fetched, start, step, now)
        latest = next(((ts, v) for ts, v in reversed(trend) if v is not None), None)
        if latest is None:
            required = [k for k in fetched if k not in check.optional]
            all_empty = all(not fetched[k] for k in required)
            state: CheckState = check.empty if all_empty else "unknown"
            if all_empty:
                reason = "no such series (as expected)" if state == "healthy" else check.empty_reason
            else:
                missing = ", ".join(k for k in required if not fetched[k])
                reason = f"{check.empty_reason} (missing: {missing})" if missing else \
                    "the parts of this check have no samples at the same times"
            result = self._base(check, service, svc, now, state, reason, query=query_text)
            result.trend = [v for _, v in trend]
            return result
        ts, value = latest
        age = (now.timestamp() - ts)
        warn, fire = thresholds_for(check, self.config, svc)
        result = self._base(check, service, svc, now, "healthy", "", query=query_text)
        result.trend = [v for _, v in trend]
        result.data_age_seconds = max(0.0, age)
        result.value = value
        if age > st.stale_after_seconds:
            result.state, result.reason = "unknown", f"newest sample is {age / 60:.0f} min old (stale)"
            return result
        if math.isnan(value):
            result.state, result.reason = "unknown", check.empty_reason
            return result
        result.state = judge(value, warn, fire, check.direction, inclusive=check.unit == "count")
        if check.judge:
            last_parts = {k: (series[-1][1] if series else math.nan) for k, series in fetched.items()}
            verdict = check.judge(value, last_parts, svc)
            if verdict:
                result.state, result.reason = verdict
        if not result.reason:
            result.reason = f"{result.value_text()} ({result.threshold_text() or 'no threshold'})"
        return result

    @staticmethod
    def _combine_trend(check: Check, fetched: dict[str, Series], start: datetime, step: int,
                       now: datetime) -> list[tuple[float, float | None]]:
        n = int((now - start).total_seconds() // step) + 1
        grid = [start.timestamp() + i * step for i in range(n)]
        aligned: dict[str, dict[int, float]] = {}
        for k, s in fetched.items():
            aligned[k] = {round((ts - grid[0]) / step): v for ts, v in s}
        out: list[tuple[float, float | None]] = []
        for i, ts in enumerate(grid):
            vals = {k: a.get(i) for k, a in aligned.items()}
            if check.combine is None:
                v = vals.get("v") if "v" in vals else next(iter(vals.values()), None)
            elif any(v is None for k, v in vals.items() if k not in check.optional):
                v = None
            else:
                try:
                    v = check.combine({k: (math.nan if x is None else x) for k, x in vals.items()})
                except (ZeroDivisionError, KeyError):
                    v = math.nan
            out.append((ts, v))
        return out


def results_by_group(results: list[CheckResult]) -> dict[str, list[CheckResult]]:
    out: dict[str, list[CheckResult]] = {k: [] for k, _ in GROUPS}
    for r in results:
        out.setdefault(r.group, []).append(r)
    return out


def dump(results: list[CheckResult]) -> list[dict[str, Any]]:
    return [r.model_dump(mode="json") for r in results]
