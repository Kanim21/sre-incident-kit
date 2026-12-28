"""Live adapters against mocked HTTP APIs (Prometheus, Argo CD, Grafana)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx

from sre_kit.adapters.changes import ArgoCDCollector, ChangeStore, GrafanaAnnotationsCollector, sync
from sre_kit.adapters.prometheus import PrometheusMetricsSource
from sre_kit.models import AUTH_ERRORS, RPS, ChangeKind

T = datetime(2026, 11, 17, 14, 0, tzinfo=timezone.utc)


def _client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_prometheus_query_range_alignment() -> None:
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.url.path == "/api/v1/query_range"
        q = req.url.params["query"]
        seen.append(q)
        base = T.timestamp()
        value = "5" if "401|403" in q else "100"
        # second sample missing -> None in the grid
        return httpx.Response(200, json={"status": "success", "data": {"resultType": "matrix", "result": [
            {"metric": {}, "values": [[base, value], [base + 120, value]]}]}})

    src = PrometheusMetricsSource("http://thanos:9090/", queries={"extra": 'up{job="${service}"}'}, client=_client(handler))
    frame = src.fetch("checkout", "shop", T, T + timedelta(minutes=2))
    assert frame.series[RPS] == [100.0, None, 100.0]
    assert frame.series[AUTH_ERRORS][0] == 5.0
    assert any('service="checkout"' in q for q in seen) and 'up{job="checkout"}' in seen


def test_argocd_history_to_change_events() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.url.path == "/api/v1/applications/checkout"
        return httpx.Response(200, json={
            "metadata": {"annotations": {}},
            "spec": {"destination": {"namespace": "shop"}},
            "status": {"history": [
                {"id": 56, "revision": "aaa111", "deployedAt": "2026-11-17T12:00:00Z"},
                {"id": 57, "revision": "bbb222", "deployedAt": "2026-11-17T13:40:00Z"},
            ]},
        })

    events = ArgoCDCollector("https://argocd", {"checkout": "checkout"}, client=_client(handler)).collect(
        T - timedelta(hours=1), T)
    assert [e.id for e in events] == ["argocd-checkout-57"]
    assert events[0].rollback_command == "argocd app rollback checkout 56"
    assert events[0].metadata["namespace"] == "shop"


def test_grafana_annotations_to_change_events(tmp_path) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.url.params.get_list("tags") == ["change"]
        return httpx.Response(200, json=[
            {"id": 9, "time": int(T.timestamp() * 1000), "tags": ["change", "service:search", "kind:terraform",
             "source:terraform"], "text": "idle_timeout 60 -> 30\nRollback: kubectl rollout undo deployment/search -n shop"},
            {"id": 10, "time": int(T.timestamp() * 1000), "tags": ["change"], "text": "no service tag, ignored"},
        ])

    collector = GrafanaAnnotationsCollector("http://grafana:3000", client=_client(handler))
    store = ChangeStore(tmp_path / "c.db")
    assert sync(store, [collector], T - timedelta(hours=1), T + timedelta(hours=1)) == 1
    [event] = store.all()
    assert event.kind is ChangeKind.TERRAFORM and event.source == "terraform"
    assert event.rollback_command == "kubectl rollout undo deployment/search -n shop"
    assert event.diff_summary == "idle_timeout 60 -> 30"
