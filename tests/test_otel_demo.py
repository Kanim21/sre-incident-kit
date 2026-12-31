"""OpenTelemetry Demo: the shipped config and the read-only Jaeger and OpenSearch adapters (fake HTTP only)."""
from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import yaml

from sre_kit.adapters.otel import JaegerTraces, OpenSearchLogs, trace_hex
from sre_kit.adapters.prometheus import QueryError
from sre_kit.config import PrometheusEndpoint
from sre_kit.practice.drivers import OTEL_FLAGS, otel_config_path
from sre_kit.runtime import Runtime

T0 = datetime(2026, 12, 30, 10, 0, tzinfo=UTC)
TID = "0123456789abcdef0123456789abcdef"


def client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def span(tid, *, start=0, dur_ms=10, code=None, parent="", name="GET /"):
    s = int(T0.timestamp() * 1e9) + start
    sp = {"traceId": tid, "startTimeUnixNano": str(s), "endTimeUnixNano": str(s + int(dur_ms * 1e6)), "name": name,
          "parentSpanId": parent}
    if code is not None:
        sp["status"] = {"code": code}
    return sp


def jaeger(spans, seen=None, status=200):
    def h(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(req)
        assert req.method == "GET" and req.url.path == "/jaeger/ui/api/v3/traces"
        return httpx.Response(status, json={"result": {"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]}})
    return JaegerTraces("http://x/jaeger/ui", client=client(h))


def test_trace_ids_hex_or_base64_and_nothing_else():
    assert trace_hex(TID.upper()) == TID
    assert trace_hex(base64.b64encode(bytes.fromhex(TID)).decode()) == TID
    assert trace_hex("../../etc") is None and trace_hex("") is None


@pytest.mark.parametrize("code", [2, "STATUS_CODE_ERROR"])
def test_error_traces_either_status_form(code):
    seen = []
    j = jaeger([span(TID, code=code), span("f" * 32), span("not-an-id", code=2)], seen)
    out = j.search("cart", T0, T0 + timedelta(minutes=5), kind="error", slow_ms=500, limit=5)
    assert [t.trace_id for t in out] == [TID] and out[0].url.endswith(f"/trace/{TID}")
    assert seen[0].url.params["query.serviceName"] == "cart" and "query.durationMin" not in seen[0].url.params


def test_slow_traces_use_the_whole_trace_duration():
    j = jaeger([span(TID, dur_ms=100), span(TID, start=int(900e6), dur_ms=200, parent="p"), span("e" * 32, dur_ms=50)])
    out = j.search("cart", T0, T0 + timedelta(minutes=5), kind="slow", slow_ms=500, limit=5)
    assert [t.trace_id for t in out] == [TID] and out[0].duration_ms == pytest.approx(1100)


def test_jaeger_404_means_no_traces_and_errors_are_query_errors():
    def nf(req):
        return httpx.Response(404, json={})
    assert JaegerTraces("http://x", client=client(nf)).search("a", T0, T0, kind="error", slow_ms=1, limit=1) == []

    def boom(req):
        return httpx.Response(500, text="no")
    with pytest.raises(QueryError):
        JaegerTraces("http://x", client=client(boom)).search("a", T0, T0, kind="error", slow_ms=1, limit=1)


def test_opensearch_reads_only_and_returns_lines_and_counts():
    seen = []

    def h(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        body = json.loads(req.content)
        if body["size"] == 0:
            return httpx.Response(200, json={"aggregations": {"per": {"buckets": [
                {"key": T0.timestamp() * 1000, "doc_count": 3}]}}})
        return httpx.Response(200, json={"hits": {"hits": [{"_source": {"body": "payment failed"}}]}})

    o = OpenSearchLogs("http://x", client=client(h))
    assert o.error_lines("payment", T0, T0 + timedelta(minutes=5), 10) == ["payment failed"]
    assert o.error_count("payment", T0, T0 + timedelta(minutes=5), 60) == [(T0.timestamp(), 3.0)]
    for r in seen:
        assert r.method == "POST" and r.url.path == "/otel-logs-*/_search"
        q = json.loads(r.content)["query"]["bool"]["filter"][0]
        assert q == {"match_phrase": {"resource.service.name": "payment"}}


@pytest.mark.parametrize("index", ["../_all", "a b", "_all", "x/_delete_by_query"])
def test_opensearch_index_must_be_a_plain_pattern(index):
    with pytest.raises(ValueError):
        OpenSearchLogs("http://x", index=index)


def test_triage_queries_only_known_series():
    PrometheusEndpoint(triage_queries={"rps": "sum(rate(x[1m]))"})
    with pytest.raises(ValueError):
        PrometheusEndpoint(triage_queries={"evil": "x"})


def test_shipped_config_loads_and_uses_the_read_only_adapters(tmp_path):
    with Runtime.open(state=tmp_path, config_path=otel_config_path(), no_llm=True) as rt:
        assert type(rt.traces()).__name__ == "JaegerTraces"
        assert type(rt.logs()).__name__ == "OpenSearchLogs"
        for url in (rt.config.prometheus.url, rt.config.loki.url, rt.config.tempo.url):
            assert url.startswith("http://127.0.0.1:")  # port-forwards the kit starts, never a remote
        services = set(rt.config.services)
    assert {f.service for f in OTEL_FLAGS} <= services


def test_shipped_config_never_reads_flagd_or_flag_names():
    text = otel_config_path().read_text()
    doc = yaml.safe_load(text)
    blob = json.dumps(doc).lower()
    assert "flagd" not in blob
    for f in OTEL_FLAGS:
        assert f.name.lower() not in blob


def test_small_profile_values_turn_components_off():
    from sre_kit.lab import pack_dir
    v = yaml.safe_load((pack_dir() / "otel-demo" / "values-small.yaml").read_text())
    off = [k for k, c in (v.get("components") or {}).items() if c.get("enabled") is False]
    assert off
