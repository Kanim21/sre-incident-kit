"""Signal sources other than Prometheus: Loki, Tempo, Argo CD status, and demo data.

Argo CD status arrives two ways: polling the read-only API, and a token-protected
webhook (``POST /webhook/argocd``) fed by Argo CD notifications. Both go through
:class:`ArgoTracker`, which debounces: an app that is OutOfSync only while a sync is
running, or for less than the grace period, does not count.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any

import httpx
from pydantic import BaseModel

from sre_kit.adapters.logs import LogsBackend, TracesBackend, log_selector
from sre_kit.adapters.prometheus import QueryError, explain_http_error
from sre_kit.config import Config, ServiceConfig
from sre_kit.models import utcnow
from sre_kit.signals import (
    CLUSTER,
    GROUPS,
    HOW_TO_CONNECT,
    Check,
    CheckResult,
    CheckState,
    SignalEvaluator,
    default_checks,
    judge,
    thresholds_for,
)
from sre_kit.store import IncidentStore


def _result(check: Check, config: Config, service: str, svc: ServiceConfig | None, now: datetime, *,
            state: CheckState, reason: str, value: float | None = None, query: str = "",
            trend: list[float | None] | None = None, age: float | None = None, source: str | None = None) -> CheckResult:
    warn, fire = thresholds_for(check, config, svc)
    return CheckResult(group=check.group, check=check.id, title=check.title, service=service, state=state, value=value,
                       warn=warn, fire=fire, direction=check.direction, unit=check.unit, reason=reason, query=query,
                       source=source or check.source, trend=trend or [], data_age_seconds=age, evaluated_at=now,
                       how_to_connect=HOW_TO_CONNECT.get(check.needs_hint) if state == "not_configured" else None,
                       connect_key=check.needs_hint if state == "not_configured" else None)


class LokiSignals:
    """error_logs: error lines in the last 5 minutes against the previous hour's 5-minute average."""

    MIN_LINES = 10

    def __init__(self, backend: LogsBackend, config: Config) -> None:
        self.backend, self.config = backend, config

    def evaluate(self, check: Check, service: str, svc: ServiceConfig | None, now: datetime) -> CheckResult | None:
        if check.name != "error_logs":
            return None
        selector = log_selector(svc.log_selector if svc else None, service, svc.namespace if svc else "default")
        query = f"5-minute error-line counts for {selector}"
        try:
            points = self.backend.error_count(selector, now - timedelta(minutes=65), now, 300)
        except QueryError as exc:
            return _result(check, self.config, service, svc, now, state="unknown", reason=str(exc), query=query)
        counts = [v for _, v in points]
        latest = counts[-1] if counts else 0.0
        history = counts[:-1] or [0.0]
        mean = sum(history) / len(history)
        warn, fire = thresholds_for(check, self.config, svc)
        if latest < self.MIN_LINES:
            ratio = latest / mean if mean else 0.0
            return _result(check, self.config, service, svc, now, state="healthy", value=ratio, query=query,
                           trend=list(counts), reason=f"{latest:.0f} error lines in 5m (under the {self.MIN_LINES}-line floor)")
        ratio = latest / mean if mean else math.inf
        state = judge(ratio, warn, fire, "above")
        return _result(check, self.config, service, svc, now, state=state, value=ratio, query=query, trend=list(counts),
                       reason=f"{latest:.0f} error lines in 5m vs {mean:.1f} per 5m in the previous hour")


class TempoSignals:
    """failed_traces: traces with an error status in the last 15 minutes."""

    def __init__(self, backend: TracesBackend, config: Config) -> None:
        self.backend, self.config = backend, config

    def evaluate(self, check: Check, service: str, svc: ServiceConfig | None, now: datetime) -> CheckResult | None:
        if check.name != "failed_traces":
            return None
        name = (svc.trace_service if svc and svc.trace_service else service)
        slow_ms = (svc.latency_threshold_seconds if svc else 0.5) * 1000
        query = f'{{ resource.service.name = "{name}" && status = error }} (last 15m)'
        try:
            found = self.backend.search(name, now - timedelta(minutes=15), now, kind="error", slow_ms=slow_ms, limit=100)
        except QueryError as exc:
            return _result(check, self.config, service, svc, now, state="unknown", reason=str(exc), query=query)
        warn, fire = thresholds_for(check, self.config, svc)
        n = float(len(found))
        return _result(check, self.config, service, svc, now, state=judge(n, warn, fire, "above", inclusive=True),
                       value=n, query=query,
                       reason=f"{len(found)} failed traces in 15m" + (" (search capped at 100)" if len(found) >= 100 else ""))


# ---------------------------------------------------------------------------
# Argo CD
# ---------------------------------------------------------------------------


class ArgoAppState(BaseModel):
    app: str
    sync_status: str = "Unknown"
    health_status: str = "Unknown"
    operation_phase: str | None = None
    message: str | None = None
    observed_at: datetime
    source: str = "poll"
    out_of_sync_since: datetime | None = None
    unhealthy_since: datetime | None = None
    last_failed_at: datetime | None = None


FAILED_PHASES = {"Failed", "Error"}
UNHEALTHY = {"Degraded", "Missing"}


class ArgoTracker:
    """Debounced Argo CD app state, persisted in the store so a restart keeps the timers."""

    KEY = "argocd_apps"

    def __init__(self, store: IncidentStore | None, config: Config) -> None:
        self.store, self.config = store, config
        self.apps: dict[str, ArgoAppState] = {}
        self.reload()

    def reload(self) -> None:
        """Re-read the shared state (the webhook and the poller may run in different processes)."""
        raw = self.store.get_meta(self.KEY, {}) if self.store else {}
        self.apps = {k: ArgoAppState.model_validate(v) for k, v in raw.items()}

    def observe(self, app: str, *, sync_status: str | None, health_status: str | None,
                operation_phase: str | None = None, message: str | None = None, at: datetime | None = None,
                source: str = "poll") -> ArgoAppState:
        at = at or utcnow()
        self.reload()
        prev = self.apps.get(app)
        sync = sync_status or (prev.sync_status if prev else "Unknown")
        health = health_status or (prev.health_status if prev else "Unknown")
        state = ArgoAppState(app=app, sync_status=sync, health_status=health, operation_phase=operation_phase,
                             message=(message or "")[:500] or None, observed_at=at, source=source)
        state.out_of_sync_since = ((prev.out_of_sync_since if prev and prev.out_of_sync_since else at)
                                   if sync == "OutOfSync" else None)
        state.unhealthy_since = ((prev.unhealthy_since if prev and prev.unhealthy_since else at)
                                 if health in UNHEALTHY else None)
        if operation_phase in FAILED_PHASES:
            state.last_failed_at = at
        elif operation_phase == "Succeeded":
            state.last_failed_at = None
        else:
            state.last_failed_at = prev.last_failed_at if prev else None
        self.apps[app] = state
        self.save()
        return state

    def save(self) -> None:
        if self.store:
            self.store.set_meta(self.KEY, {k: v.model_dump(mode="json") for k, v in self.apps.items()})

    def counts(self, apps: Iterable[str], now: datetime) -> dict[str, list[str]]:
        st = self.config.signals
        out: dict[str, list[str]] = {"out_of_sync": [], "degraded": [], "sync_failed": [], "unknown": []}
        for app in apps:
            s = self.apps.get(app)
            if s is None:
                out["unknown"].append(app)
                continue
            if (s.out_of_sync_since and s.operation_phase != "Running"
                    and (now - s.out_of_sync_since).total_seconds() >= st.argocd_out_of_sync_grace_seconds):
                out["out_of_sync"].append(app)
            if s.unhealthy_since and (now - s.unhealthy_since).total_seconds() >= st.argocd_degraded_grace_seconds:
                out["degraded"].append(app)
            if s.last_failed_at:
                out["sync_failed"].append(app)
        return out


class ArgoPoller:
    """Read-only poll of ``GET /api/v1/applications``."""

    def __init__(self, base_url: str, *, token: str | None, token_env: str | None, timeout: float = 10.0,
                 client: httpx.Client | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.token_env = token_env
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self.client = client or httpx.Client(timeout=timeout, headers=headers)

    def applications(self) -> list[dict[str, Any]]:
        try:
            resp = self.client.get(f"{self.base_url}/api/v1/applications")
            resp.raise_for_status()
            items = resp.json().get("items") or []
            if not isinstance(items, list):
                raise ValueError("items is not a list")
            return items
        except Exception as exc:  # noqa: BLE001
            raise QueryError(explain_http_error("Argo CD", self.base_url, exc, self.token_env)) from exc

    def poll(self, tracker: ArgoTracker, apps: set[str]) -> int:
        n = 0
        for item in self.applications():
            name = str((item.get("metadata") or {}).get("name", ""))
            if name not in apps:
                continue
            status = item.get("status") or {}
            op = status.get("operationState") or {}
            tracker.observe(name, sync_status=(status.get("sync") or {}).get("status"),
                            health_status=(status.get("health") or {}).get("status"),
                            operation_phase=op.get("phase"), message=op.get("message"), source="poll")
            n += 1
        return n


class ArgoSignals:
    """control_plane.*: counts of debounced app states for a service's Argo CD apps."""

    def __init__(self, tracker: ArgoTracker, config: Config, poller: ArgoPoller | None = None) -> None:
        self.tracker, self.config, self.poller = tracker, config, poller
        self.poll_error: str | None = None
        self.polled_at: datetime | None = None

    def refresh(self) -> None:
        """Poll Argo CD once (if a URL is configured); the error is kept to explain Unknown."""
        self.tracker.reload()
        if not self.poller:
            return
        apps = {a for s in self.config.services.values() for a in s.argocd_apps}
        try:
            self.poller.poll(self.tracker, apps)
            self.poll_error, self.polled_at = None, utcnow()
        except QueryError as exc:
            self.poll_error = str(exc)

    def evaluate(self, check: Check, service: str, svc: ServiceConfig | None, now: datetime) -> CheckResult | None:
        if svc is None or not svc.argocd_apps:
            return _result(check, self.config, service, svc, now, state="not_configured",
                           reason="no Argo CD apps listed for this service")
        counts = self.tracker.counts(svc.argocd_apps, now)
        query = "Argo CD apps: " + ", ".join(svc.argocd_apps)
        stale_after = max(self.config.signals.stale_after_seconds, 3 * self.config.poll.interval_seconds)
        ages = [(now - self.tracker.apps[a].observed_at).total_seconds() for a in svc.argocd_apps if a in self.tracker.apps]
        if self.poll_error and (not ages or min(ages) > stale_after):
            return _result(check, self.config, service, svc, now, state="unknown", reason=self.poll_error, query=query)
        if counts["unknown"] and len(counts["unknown"]) == len(svc.argocd_apps):
            return _result(check, self.config, service, svc, now, state="unknown", query=query,
                           reason="no status received yet for " + ", ".join(counts["unknown"]))
        hits = counts[check.name]
        warn, fire = thresholds_for(check, self.config, svc)
        state = judge(float(len(hits)), warn, fire, "above", inclusive=True)
        reason = (", ".join(hits) if hits else "none") + {
            "out_of_sync": f" (OutOfSync longer than {self.config.signals.argocd_out_of_sync_grace_seconds}s, no sync running)",
            "degraded": f" (Degraded/Missing longer than {self.config.signals.argocd_degraded_grace_seconds}s)",
            "sync_failed": " (last sync operation failed)"}[check.name]
        if counts["unknown"]:
            reason += "; no status yet for " + ", ".join(counts["unknown"])
        if not self.poller and ages:
            reason += f"; webhook only, last event {min(ages) / 60:.0f} min ago"
        return _result(check, self.config, service, svc, now, state=state, value=float(len(hits)), query=query,
                       reason=reason, age=min(ages) if ages else None)


# ---------------------------------------------------------------------------
# Demo
# ---------------------------------------------------------------------------


class DemoSignals:
    """Synthetic, deterministic signals for demo mode. Each group can be made to fire and recover.

    Every check in the demo config is "connected" to simulated data except the
    connection-pool check (no query configured), which shows Not configured on purpose.
    """

    KEY = "demo_signal_overrides"

    def __init__(self, store: IncidentStore, config: Config) -> None:
        self.store, self.config = store, config

    def overrides(self) -> dict[str, str]:
        return dict(self.store.get_meta(self.KEY, {}))

    def set_group(self, group: str, state: str | None) -> None:
        if group not in dict(GROUPS):
            raise ValueError(f"unknown group {group!r}")
        if state not in (None, "firing", "healthy"):
            raise ValueError("state must be firing or healthy")
        current = self.overrides()
        if state in (None, "healthy"):
            current.pop(group, None)
        else:
            current[group] = state
        self.store.set_meta(self.KEY, current)

    def evaluate(self, now: datetime | None = None) -> list[CheckResult]:
        now = now or utcnow()
        firing = self.overrides()
        evaluator = SignalEvaluator(self.config, prom=None)
        out: list[CheckResult] = []
        for check in default_checks(self.config):
            services: list[tuple[str, ServiceConfig | None]] = (
                [(CLUSTER, None)] if check.scope == "cluster" else list(self.config.services.items()))
            first_hot = True
            for name, svc in services:
                missing = check.needs(self.config, name, svc) if check.needs else None
                if check.source == "argocd" and (svc is None or not svc.argocd_apps):
                    missing = "no Argo CD apps listed for this service"
                if missing:
                    out.append(evaluator._base(check, name, svc, now, "not_configured", missing))
                    continue
                hot = firing.get(check.group) == "firing" and first_hot  # the first eligible service fires
                first_hot = False
                out.append(self._synthetic(check, name, svc, now, hot))
        return out

    def _synthetic(self, check: Check, service: str, svc: ServiceConfig | None, now: datetime, hot: bool) -> CheckResult:
        warn, fire = thresholds_for(check, self.config, svc)
        above = check.direction == "above"
        limit = fire if fire is not None else warn
        if limit is None:
            limit = 1.0
        if above:
            calm = (warn if warn is not None else limit) * 0.3
            hotv = limit * 1.6 if limit else 1.0
        else:
            calm = (warn if warn is not None else limit) * 1.5
            hotv = limit * 0.4
        if check.unit == "count" and above:
            calm, hotv = 0.0, max(1.0, math.ceil(limit))
        if check.id == "traffic.absent":
            calm, hotv = 0.0, 1.0
        seed = (sum(map(ord, check.id + service)) % 7) / 20
        trend: list[float | None] = []
        for k in range(30):
            wobble = 1 + seed * math.sin(k / 3)
            base = calm * wobble if calm else 0.0
            if hot and k >= 25:
                base = calm + (hotv - calm) * ((k - 24) / 5)
            if check.unit == "%":
                base = min(base, 1.0)
            trend.append(round(base, 6))
        value = trend[-1] if trend[-1] is not None else 0.0
        state = judge(value, warn, fire, check.direction, inclusive=check.unit == "count")
        if check.id == "traffic.absent":
            state = "firing" if hot else "healthy"
        result = _result(check, self.config, service, svc, now, state=state, reason="", value=value, trend=trend, age=15.0,
                         source="demo", query="(demo data) " + (next(iter(check.parts.values()), "") or check.title))
        result.reason = "demo data, forced to fire" if hot else "demo data"
        return result


class SignalEngine:
    """Evaluates every signal for a runtime: demo data, or Prometheus plus the side sources."""

    def __init__(self, config: Config, store: IncidentStore, *, demo: bool, prom: Any = None,
                 logs: LogsBackend | None = None, traces: TracesBackend | None = None,
                 argo_poller: ArgoPoller | None = None, argo_webhook: bool = False) -> None:
        self.config, self.store, self.demo = config, store, demo
        self.demo_source = DemoSignals(store, config) if demo else None
        self.tracker = ArgoTracker(store, config)
        side: dict[str, Any] = {}
        if logs:
            side["loki"] = LokiSignals(logs, config)
        if traces:
            side["tempo"] = TempoSignals(traces, config)
        self.argo: ArgoSignals | None = None
        if argo_poller or argo_webhook:
            self.argo = ArgoSignals(self.tracker, config, argo_poller)
            side["argocd"] = self.argo
        self.evaluator = SignalEvaluator(config, prom=prom, side=side)

    def evaluate(self, now: datetime | None = None, *, groups: set[str] | None = None) -> list[CheckResult]:
        if self.demo_source:
            results = self.demo_source.evaluate(now)
            return [r for r in results if not groups or r.group in groups]
        if self.argo and (not groups or "control_plane" in groups):
            self.argo.refresh()
        return self.evaluator.evaluate(now, groups=groups)
