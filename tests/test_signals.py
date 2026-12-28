"""Detection signals: fixture-driven checks for the nine groups, plus Loki, Tempo, Argo CD and demo sources."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from sre_kit.adapters.prometheus import QueryError
from sre_kit.config import parse_config
from sre_kit.models import TraceRef
from sre_kit.signal_sources import ArgoSignals, ArgoTracker, DemoSignals, LokiSignals, TempoSignals
from sre_kit.signals import GROUPS, SignalEvaluator, default_checks, render, summarize
from sre_kit.store import IncidentStore

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "signals"
NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)


class FakeProm:
    """Answers range queries from a ``check id[.part] -> value`` table (anything else is empty)."""

    def __init__(self, config, service: str, values: dict) -> None:
        svc = config.services.get(service)
        self.table: dict[str, object] = {}
        for check in default_checks(config):
            for part, template in check.parts.items():
                key = check.id if len(check.parts) == 1 else f"{check.id}.{part}"
                if key in values:
                    sel_svc = svc if check.scope == "service" else None
                    name = service if check.scope == "service" else "(cluster)"
                    self.table[render(template, name, sel_svc)] = values[key]
        self.queries: list[str] = []

    def range(self, promql: str, start: datetime, end: datetime, step: int):
        self.queries.append(promql)
        spec = self.table.get(promql)
        if spec is None:
            return []
        age = 0.0
        if isinstance(spec, dict):
            if "error" in spec:
                raise QueryError(spec["error"])
            age, spec = float(spec.get("age", 0)), spec["value"]
        last = end.timestamp() - age
        points, ts = [], start.timestamp()
        while ts <= last + 1e-6:
            points.append((ts, float(spec)))
            ts += step
        return [points] if points else []


def _load(name: str):
    data = json.loads((FIXTURES / name).read_text())
    cfg = parse_config(data["config"], env=False)
    return data, cfg


@pytest.mark.parametrize("name", sorted(p.name for p in FIXTURES.glob("*.json")))
def test_signal_fixture(name: str) -> None:
    data, cfg = _load(name)
    results = SignalEvaluator(cfg, prom=FakeProm(cfg, "checkout", data["values"])).evaluate(NOW)
    by_id = {r.check: r for r in results if r.service in ("checkout", "(cluster)")}
    for check_id, state in data["expect"].items():
        assert by_id[check_id].state == state, f"{name}: {check_id} is {by_id[check_id].state} ({by_id[check_id].reason})"
    groups = {g.group: g.state for g in summarize(results)}
    for group, state in data["expect_groups"].items():
        assert groups[group] == state, f"{name}: group {group} is {groups[group]}"
    # unknown always carries a reason; nothing unknown or unconfigured is ever called healthy
    for r in results:
        if r.state in ("unknown", "not_configured"):
            assert r.reason
    # logs/traces and control plane have no source here: Not configured, never healthy
    assert groups["logs_traces"] == "not_configured" and groups["control_plane"] == "not_configured"


def test_nine_groups_and_unconfigured_prometheus() -> None:
    cfg = parse_config({"services": {"checkout": {}}}, env=False)
    results = SignalEvaluator(cfg, prom=None).evaluate(NOW)
    groups = summarize(results)
    assert [g.group for g in groups] == [k for k, _ in GROUPS] and len(groups) == 9
    assert all(g.state == "not_configured" for g in groups)
    assert all(r.how_to_connect for r in results)


def test_cpu_near_limit_with_more_traffic_is_load_not_regression() -> None:
    data, cfg = _load("saturation.json")
    values = {**data["values"], "saturation.cpu.rps_now": 220, "saturation.memory.rps_now": 220}  # same series
    by_id = {r.check: r for r in SignalEvaluator(cfg, prom=FakeProm(cfg, "checkout", values)).evaluate(NOW)}
    assert by_id["saturation.cpu"].state == "warning" and "load" in by_id["saturation.cpu"].reason


def test_slow_200s_do_not_need_errors() -> None:
    """The latency SLI counts slow requests from histogram buckets, whatever their status code."""
    cfg = parse_config({"services": {"checkout": {"latency_threshold_seconds": 0.25}}}, env=False)
    [check] = [c for c in default_checks(cfg) if c.id == "latency.burn_1h_5m"]
    q = render(check.parts["long"], "checkout", cfg.services["checkout"])
    assert 'le="0.25"' in q and "code" not in q and "http_request_duration_seconds_bucket" in q


def test_traffic_queries_do_not_use_error_ratios() -> None:
    cfg = parse_config({"services": {"checkout": {}}}, env=False)
    for c in default_checks(cfg):
        if c.group == "traffic":
            for part in c.parts.values():
                assert "5.." not in part


def test_disabled_and_threshold_overrides() -> None:
    data, cfg = _load("errors_fast_burn.json")
    cfg = parse_config({**data["config"], "signals": {"disabled": ["errors.burn_1h_5m"]},
                        "services": {"checkout": {**data["config"]["services"]["checkout"],
                                                  "thresholds": {"errors.http_5xx": {"warn": 0.05, "fire": 0.1}}}}},
                       env=False)
    by_id = {r.check: r for r in SignalEvaluator(cfg, prom=FakeProm(cfg, "checkout", data["values"])).evaluate(NOW)}
    assert by_id["errors.burn_1h_5m"].state == "not_configured"
    assert by_id["errors.http_5xx"].state == "healthy"  # 2% is under the overridden 5% warning


def test_per_service_query_override() -> None:
    cfg = parse_config({"services": {"checkout": {"queries": {"saturation.pool": "max(pool_in_use)"}}}}, env=False)
    prom = FakeProm(cfg, "checkout", {})
    prom.table["max(pool_in_use)"] = 0.99
    by_id = {r.check: r for r in SignalEvaluator(cfg, prom=prom).evaluate(NOW)}
    assert by_id["saturation.pool"].state == "firing" and by_id["saturation.pool"].query == "max(pool_in_use)"


# -- Loki / Tempo ---------------------------------------------------------------------------


class FakeLogs:
    def __init__(self, counts=None, error: str | None = None) -> None:
        self.counts, self.error = counts or [], error

    def error_count(self, selector, start, end, step):
        if self.error:
            raise QueryError(self.error)
        return [(start.timestamp() + i * step, float(v)) for i, v in enumerate(self.counts)]

    def error_lines(self, selector, start, end, limit):
        return []


class FakeTraces:
    def __init__(self, n: int = 0, error: str | None = None) -> None:
        self.n, self.error = n, error

    def search(self, service, start, end, *, kind, slow_ms, limit):
        if self.error:
            raise QueryError(self.error)
        return [TraceRef(trace_id=f"t{i}", root="GET /pay", duration_ms=10, kind="error") for i in range(self.n)]


def _logs_result(source, check_id: str):
    cfg = parse_config({"services": {"checkout": {}}}, env=False)
    side = {"loki": LokiSignals(source, cfg)} if isinstance(source, FakeLogs) else {"tempo": TempoSignals(source, cfg)}
    return {r.check: r for r in SignalEvaluator(cfg, prom=None, side=side).evaluate(NOW)}[check_id]


def test_error_logs_against_baseline() -> None:
    assert _logs_result(FakeLogs([4] * 12 + [40]), "logs_traces.error_logs").state == "firing"   # 10x
    assert _logs_result(FakeLogs([20] * 12 + [50]), "logs_traces.error_logs").state == "warning"  # 2.5x
    assert _logs_result(FakeLogs([0] * 12 + [6]), "logs_traces.error_logs").state == "healthy"   # under 10 lines
    assert _logs_result(FakeLogs([]), "logs_traces.error_logs").state == "healthy"               # Loki: no errors
    down = _logs_result(FakeLogs(error="could not connect to Loki"), "logs_traces.error_logs")
    assert down.state == "unknown" and "Loki" in down.reason


def test_failed_traces() -> None:
    assert _logs_result(FakeTraces(25), "logs_traces.failed_traces").state == "firing"
    assert _logs_result(FakeTraces(5), "logs_traces.failed_traces").state == "warning"
    assert _logs_result(FakeTraces(0), "logs_traces.failed_traces").state == "healthy"
    assert _logs_result(FakeTraces(error="Tempo timeout"), "logs_traces.failed_traces").state == "unknown"


# -- Argo CD --------------------------------------------------------------------------------


@pytest.fixture
def argo(tmp_path: Path):
    cfg = parse_config({"services": {"checkout": {"argocd_apps": ["checkout", "checkout-secrets"]}}}, env=False)
    store = IncidentStore(tmp_path / "db.sqlite")
    yield cfg, store
    store.close()


def _cp(cfg, store, now):
    side = {"argocd": ArgoSignals(ArgoTracker(store, cfg), cfg)}
    rs = SignalEvaluator(cfg, prom=None, side=side).evaluate(now, groups={"control_plane"})
    return {r.check: r for r in rs}


def test_argocd_brief_out_of_sync_during_sync_does_not_alert(argo) -> None:
    cfg, store = argo
    t = ArgoTracker(store, cfg)
    t.observe("checkout-secrets", sync_status="Synced", health_status="Healthy", at=NOW - timedelta(minutes=30))
    t.observe("checkout", sync_status="OutOfSync", health_status="Healthy", operation_phase="Running",
              at=NOW - timedelta(minutes=9))
    assert _cp(cfg, store, NOW)["control_plane.out_of_sync"].state == "healthy"  # a sync is running
    t.observe("checkout", sync_status="Synced", health_status="Healthy", operation_phase="Succeeded",
              at=NOW - timedelta(minutes=8))
    t.observe("checkout", sync_status="OutOfSync", health_status="Healthy", at=NOW - timedelta(seconds=60))
    assert _cp(cfg, store, NOW)["control_plane.out_of_sync"].state == "healthy"  # inside the 300s grace


def test_argocd_out_of_sync_degraded_failed(argo) -> None:
    cfg, store = argo
    t = ArgoTracker(store, cfg)
    t.observe("checkout", sync_status="OutOfSync", health_status="Degraded", operation_phase="Failed",
              at=NOW - timedelta(minutes=10))
    t.observe("checkout-secrets", sync_status="Synced", health_status="Healthy", at=NOW - timedelta(minutes=1))
    r = _cp(cfg, store, NOW)
    assert r["control_plane.out_of_sync"].state == "warning"
    assert r["control_plane.degraded"].state == "firing"
    assert r["control_plane.sync_failed"].state == "firing"
    # a restart keeps the timers (state lives in the store)
    t2 = ArgoTracker(store, cfg)
    assert t2.apps["checkout"].out_of_sync_since == NOW - timedelta(minutes=10)
    t2.observe("checkout", sync_status="Synced", health_status="Healthy", operation_phase="Succeeded", at=NOW)
    assert all(x.state == "healthy" for x in _cp(cfg, store, NOW).values())


def test_argocd_unknown_until_status_arrives(argo) -> None:
    cfg, store = argo
    assert _cp(cfg, store, NOW)["control_plane.degraded"].state == "unknown"
    cfg2 = parse_config({"services": {"checkout": {}}}, env=False)
    assert _cp(cfg2, store, NOW)["control_plane.degraded"].state == "not_configured"


# -- Demo -----------------------------------------------------------------------------------


def test_demo_every_group_fires_and_recovers(tmp_path: Path) -> None:
    from sre_kit.demo import demo_config

    with IncidentStore(tmp_path / "demo.db") as store:
        demo = DemoSignals(store, demo_config())
        assert all(g.state == "healthy" for g in summarize(demo.evaluate(NOW)))
        for group, _ in GROUPS:
            demo.set_group(group, "firing")
            assert {g.group: g.state for g in summarize(demo.evaluate(NOW))}[group] == "firing", group
            demo.set_group(group, "healthy")
            assert {g.group: g.state for g in summarize(demo.evaluate(NOW))}[group] == "healthy", group
        pool = [r for r in demo.evaluate(NOW) if r.check == "saturation.pool"]
        assert pool and all(r.state == "not_configured" for r in pool)
        with pytest.raises(ValueError):
            demo.set_group("nope", "firing")
