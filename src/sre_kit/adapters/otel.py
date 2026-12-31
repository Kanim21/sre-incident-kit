"""Read-only adapters for the OpenTelemetry Demo's own backends: Jaeger traces, OpenSearch logs.

Set ``tempo.api: jaeger`` or ``loki.api: opensearch`` in the config to use them. They only
read (Jaeger's ``GET /api/v3/traces``, OpenSearch's ``POST /<index>/_search``, a query that
changes nothing). As with Loki and Tempo, only redacted patterns, counts, ids and links are kept.

Facts the documentation does not state are handled both ways and listed in DECISIONS.md:
a trace id may arrive as hex or base64; a span's error status may be ``2`` or
``"STATUS_CODE_ERROR"``; Jaeger may answer "no traces" with HTTP 404.
"""

from __future__ import annotations

import base64
import binascii
import re
from datetime import UTC, datetime
from typing import Any

import httpx

from sre_kit.adapters.logs import _Http
from sre_kit.adapters.prometheus import QueryError, explain_http_error
from sre_kit.models import TraceRef
from sre_kit.redact import redact

ERROR_WORDS = "error OR exception OR panic OR fatal OR failed OR timeout OR refused OR denied"
ERROR_SEVERITIES = ["ERROR", "Error", "error", "FATAL", "Fatal", "fatal", "CRITICAL", "Critical"]
_HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")


def trace_hex(raw: object) -> str | None:
    """A 128-bit trace id as lowercase hex, from hex or base64; None if it is neither."""
    s = str(raw or "")
    if _HEX32.match(s):
        return s.lower()
    try:
        b = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    return b.hex() if len(b) == 16 else None


def _is_error(span: dict[str, Any]) -> bool:
    code = (span.get("status") or {}).get("code")
    return code in (2, "2", "STATUS_CODE_ERROR")


class JaegerTraces(_Http):
    """Jaeger's query API v3 (``/api/v3/traces``), as served by Jaeger v2."""

    name = "jaeger"
    product = "Jaeger"

    def __init__(self, base_url: str, *, token: str | None = None, token_env: str | None = None,
                 timeout: float = 10.0, trace_url: str | None = None, client: httpx.Client | None = None) -> None:
        super().__init__(base_url, token=token, token_env=token_env, timeout=timeout, client=client)
        self.trace_url = trace_url

    def link(self, trace_id: str) -> str:
        if self.trace_url:
            return self.trace_url.replace("${trace_id}", trace_id)
        return f"{self.base_url}/trace/{trace_id}"

    def _query(self, params: dict[str, object]) -> dict[str, Any]:
        try:
            resp = self.client.get(f"{self.base_url}/api/v3/traces", params=params)
            if resp.status_code == 404:
                return {}  # Jaeger answers "no traces found" with 404
            resp.raise_for_status()
            body = resp.json()
        except Exception as exc:  # noqa: BLE001
            raise QueryError(explain_http_error(self.product, self.base_url, exc, self.token_env)) from exc
        if not isinstance(body, dict):
            raise QueryError(explain_http_error(self.product, self.base_url, ValueError("not a JSON object")))
        return body.get("result", body) if isinstance(body.get("result", body), dict) else {}

    def search(self, service: str, start: datetime, end: datetime, *, kind: str, slow_ms: float,
               limit: int) -> list[TraceRef]:
        params: dict[str, object] = {
            "query.serviceName": service,
            "query.startTimeMin": start.astimezone(UTC).isoformat().replace("+00:00", "Z"),
            "query.startTimeMax": end.astimezone(UTC).isoformat().replace("+00:00", "Z"),
            "query.searchDepth": max(limit * 5, 20)}
        if kind != "error":
            params["query.durationMin"] = f"{int(slow_ms)}ms"
        body = self._query(params)
        traces: dict[str, dict[str, Any]] = {}
        try:
            for rs in body.get("resourceSpans") or []:
                for ss in rs.get("scopeSpans") or []:
                    for sp in ss.get("spans") or []:
                        tid = trace_hex(sp.get("traceId"))
                        if tid is None:
                            continue  # never build a link from an odd id
                        t = traces.setdefault(tid, {"start": None, "end": None, "error": False, "root": ""})
                        s, e = int(sp.get("startTimeUnixNano") or 0), int(sp.get("endTimeUnixNano") or 0)
                        t["start"] = s if t["start"] is None else min(t["start"], s)
                        t["end"] = e if t["end"] is None else max(t["end"], e)
                        t["error"] = t["error"] or _is_error(sp)
                        if not sp.get("parentSpanId"):
                            t["root"] = f"{service} {sp.get('name', '')}".strip()
        except (TypeError, ValueError, AttributeError) as exc:
            raise QueryError(explain_http_error("Jaeger", self.base_url, ValueError(str(exc)))) from exc
        out: list[TraceRef] = []
        for tid, t in traces.items():
            dur = (t["end"] - t["start"]) / 1e6 if t["start"] and t["end"] else None
            if kind == "error" and not t["error"]:
                continue
            if kind != "error" and (dur is None or dur < slow_ms):
                continue
            out.append(TraceRef(trace_id=tid, root=redact(t["root"] or service)[:200], duration_ms=dur,
                                started_at=datetime.fromtimestamp(t["start"] / 1e9, UTC) if t["start"] else None,
                                kind="error" if kind == "error" else "slow", url=self.link(tid)))
        out.sort(key=lambda r: r.started_at or datetime.min.replace(tzinfo=UTC), reverse=True)
        return out[:limit]


class OpenSearchLogs(_Http):
    """OpenSearch logs written by the Collector's opensearch exporter.

    The "selector" a service's ``log_selector`` renders to is the service name; the field
    holding it is ``service_field`` (configurable, because the demo's docs don't name it).
    """

    name = "opensearch"
    product = "OpenSearch"

    def __init__(self, base_url: str, *, index: str = "otel-logs-*", service_field: str = "resource.service.name",
                 token: str | None = None, token_env: str | None = None, timeout: float = 10.0,
                 client: httpx.Client | None = None) -> None:
        super().__init__(base_url, token=token, token_env=token_env, timeout=timeout, client=client)
        if not re.fullmatch(r"[a-z0-9][a-z0-9._*-]{0,200}", index):
            raise ValueError(f"not an index pattern: {index!r}")
        self.index, self.service_field = index, service_field

    def _search(self, body: dict[str, Any]) -> dict[str, Any]:
        try:
            resp = self.client.post(f"{self.base_url}/{self.index}/_search", json=body,
                                    params={"ignore_unavailable": "true", "allow_no_indices": "true"})
            resp.raise_for_status()
            out = resp.json()
        except Exception as exc:  # noqa: BLE001
            raise QueryError(explain_http_error(self.product, self.base_url, exc, self.token_env)) from exc
        if not isinstance(out, dict):
            raise QueryError(explain_http_error(self.product, self.base_url, ValueError("not a JSON object")))
        return out

    def _filter(self, service: str, start: datetime, end: datetime) -> dict[str, Any]:
        return {"bool": {
            "filter": [{"match_phrase": {self.service_field: service}},
                       {"range": {"@timestamp": {"gte": start.astimezone(UTC).isoformat(),
                                                 "lte": end.astimezone(UTC).isoformat()}}}],
            "should": [{"terms": {"severity.text": ERROR_SEVERITIES}},
                       {"query_string": {"query": ERROR_WORDS, "fields": ["body"]}}],
            "minimum_should_match": 1}}

    def error_lines(self, selector: str, start: datetime, end: datetime, limit: int) -> list[str]:
        out = self._search({"size": limit, "sort": [{"@timestamp": "desc"}], "_source": ["body"],
                            "query": self._filter(selector, start, end)})
        try:
            return [str((h.get("_source") or {}).get("body", "")) for h in out["hits"]["hits"]][:limit]
        except (KeyError, TypeError, AttributeError) as exc:
            raise QueryError(explain_http_error("OpenSearch", self.base_url, ValueError(str(exc)))) from exc

    def error_count(self, selector: str, start: datetime, end: datetime, step: int) -> list[tuple[float, float]]:
        out = self._search({"size": 0, "query": self._filter(selector, start, end),
                            "aggs": {"per": {"date_histogram": {"field": "@timestamp", "fixed_interval": f"{step}s",
                                                                "min_doc_count": 0}}}})
        try:
            buckets = out.get("aggregations", {}).get("per", {}).get("buckets", [])
            return [(float(b["key"]) / 1000, float(b["doc_count"])) for b in buckets]
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise QueryError(explain_http_error("OpenSearch", self.base_url, ValueError(str(exc)))) from exc
