"""Metrics sources: live Prometheus/Thanos Query and a fixture loader.

Both return a :class:`~sre_kit.models.MetricFrame` with the canonical series names
from :mod:`sre_kit.models`, so the correlator never knows where the numbers came from.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from string import Template
from typing import Protocol

import httpx

from sre_kit.models import (
    AUTH_ERRORS,
    BASELINE_ERR,
    CANARY_ERR,
    CPU_RATIO,
    EDGE_ERRORS,
    MEM_RATIO,
    RPS,
    MetricFrame,
)

#: PromQL templates. ``${service}`` and ``${namespace}`` are substituted (string.Template,
#: so PromQL braces need no escaping). Override with a JSON file via ``--queries``.
DEFAULT_QUERIES: dict[str, str] = {
    RPS: 'sum(rate(http_requests_total{service="${service}"}[1m]))',
    AUTH_ERRORS: 'sum(rate(http_requests_total{service="${service}",code=~"401|403"}[1m]))',
    EDGE_ERRORS: 'sum(rate(http_requests_total{service="${service}",code=~"502|503"}[1m]))',
    CPU_RATIO: (
        "max(sum by (namespace,pod,container) (rate(container_cpu_usage_seconds_total"
        '{namespace="${namespace}",container="${service}"}[1m]))'
        " / on (namespace,pod,container) max by (namespace,pod,container) "
        '(kube_pod_container_resource_limits{namespace="${namespace}",container="${service}",resource="cpu"}))'
    ),
    MEM_RATIO: (
        "max(max by (namespace,pod,container) (container_memory_working_set_bytes"
        '{namespace="${namespace}",container="${service}"})'
        " / on (namespace,pod,container) max by (namespace,pod,container) "
        '(kube_pod_container_resource_limits{namespace="${namespace}",container="${service}",resource="memory"}))'
    ),
    CANARY_ERR: (
        'sum(rate(http_requests_total{service="${service}",track="canary",code=~"5.."}[1m]))'
        ' / sum(rate(http_requests_total{service="${service}",track="canary"}[1m]))'
    ),
    BASELINE_ERR: (
        'sum(rate(http_requests_total{service="${service}",track="stable",code=~"5.."}[1m]))'
        ' / sum(rate(http_requests_total{service="${service}",track="stable"}[1m]))'
    ),
}


class MetricsSource(Protocol):
    """Anything that can produce a MetricFrame for a service and time range."""

    def fetch(self, service: str, namespace: str, start: datetime, end: datetime) -> MetricFrame:
        """Return samples covering ``[start, end)``."""
        ...


class FixtureMetricsSource:
    """Serves a pre-recorded MetricFrame (demo mode, tests, GameDay)."""

    def __init__(self, frame: MetricFrame) -> None:
        self.frame = frame

    @classmethod
    def from_file(cls, path: Path) -> FixtureMetricsSource:
        """Load a fixture JSON file."""
        return cls(MetricFrame.load(path))

    def fetch(self, service: str, namespace: str, start: datetime, end: datetime) -> MetricFrame:
        """Return the fixture frame (windowing is done by the correlator)."""
        if self.frame.service != service:
            raise ValueError(f"fixture holds metrics for {self.frame.service!r}, not {service!r}")
        return self.frame


class PrometheusMetricsSource:
    """Runs PromQL range queries against Prometheus or Thanos Query (``/api/v1/query_range``)."""

    def __init__(
        self,
        base_url: str,
        *,
        queries: dict[str, str] | None = None,
        step_seconds: int = 60,
        token: str | None = None,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.queries = {**DEFAULT_QUERIES, **(queries or {})}
        self.step_seconds = step_seconds
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self.client = client or httpx.Client(timeout=timeout, headers=headers)

    @staticmethod
    def load_queries(path: Path) -> dict[str, str]:
        """Read query overrides from a JSON object of ``{series_name: promql}``."""
        data = json.loads(path.read_text())
        if not isinstance(data, dict):
            raise ValueError("queries file must be a JSON object")
        return {str(k): str(v) for k, v in data.items()}

    def query_range(self, promql: str, start: datetime, end: datetime) -> list[tuple[float, float]]:
        """Run one range query; return ``(unix_ts, value)`` pairs from the first series."""
        resp = self.client.get(
            f"{self.base_url}/api/v1/query_range",
            params={
                "query": promql,
                "start": start.timestamp(),
                "end": end.timestamp(),
                "step": self.step_seconds,
            },
        )
        resp.raise_for_status()
        body = resp.json()
        if body.get("status") != "success":
            raise RuntimeError(f"Prometheus error: {body.get('error', body)}")
        result = body.get("data", {}).get("result", [])
        if not result:
            return []
        return [(float(ts), float(val)) for ts, val in result[0].get("values", [])]

    def fetch(self, service: str, namespace: str, start: datetime, end: datetime) -> MetricFrame:
        """Query every configured series and align samples onto a fixed grid."""
        n = int((end - start).total_seconds() // self.step_seconds) + 1
        series: dict[str, list[float | None]] = {}
        for name, template in self.queries.items():
            promql = Template(template).safe_substitute(service=service, namespace=namespace)
            grid: list[float | None] = [None] * n
            for ts, value in self.query_range(promql, start, end):
                idx = round((ts - start.timestamp()) / self.step_seconds)
                if 0 <= idx < n:
                    grid[idx] = value
            series[name] = grid
        return MetricFrame(service=service, start=start, step_seconds=self.step_seconds, series=series)


def covering_range(start: datetime, end: datetime, pad_minutes: int = 1) -> tuple[datetime, datetime]:
    """Pad a time range slightly so window edges have samples."""
    pad = timedelta(minutes=pad_minutes)
    return start - pad, end + pad


class QueryError(RuntimeError):
    """A read-only query failed; the message explains it in plain words."""


def explain_http_error(name: str, url: str, exc: Exception, token_env: str | None = None) -> str:
    """Plain-words reason for a failed HTTP call to an integration (never includes the token)."""
    if isinstance(exc, httpx.TimeoutException):
        return f"{name} at {url} did not answer in time (timeout). Is it overloaded, or is the URL wrong?"
    if isinstance(exc, httpx.ConnectError):
        return f"could not connect to {name} at {url}. Is the URL right and reachable from this machine?"
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        if code in (401, 403):
            where = f" Check that ${token_env} is set and valid." if token_env else ""
            return f"{name} rejected the request ({code} {'unauthorized' if code == 401 else 'forbidden'}).{where}"
        if code == 404:
            return f"{name} at {url} returned 404: the URL may point at the wrong service or path."
        return f"{name} returned HTTP {code}: it is up but failing."
    if isinstance(exc, (ValueError, KeyError, TypeError)):
        return f"{name} sent a reply this tool could not read (not the expected JSON): {exc}"
    if isinstance(exc, httpx.HTTPError):
        return f"{name} request failed: {exc.__class__.__name__}"
    return f"{name}: {exc}"


class PromClient:
    """Minimal read-only Prometheus/Thanos HTTP API client."""

    def __init__(self, base_url: str, *, token: str | None = None, token_env: str | None = None,
                 timeout: float = 10.0, client: httpx.Client | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.token_env = token_env
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self.client = client or httpx.Client(timeout=timeout, headers=headers)

    def _get(self, path: str, params: dict[str, object] | None = None) -> object:
        try:
            resp = self.client.get(f"{self.base_url}{path}", params=params)
            if resp.status_code == 400 or resp.status_code == 422:
                body = resp.json()
                raise QueryError(f"Prometheus refused the query: {body.get('error', 'bad request')}")
            resp.raise_for_status()
            body = resp.json()
            if not isinstance(body, dict) or body.get("status") != "success":
                raise ValueError(f"status {body.get('status') if isinstance(body, dict) else body!r}")
            return body.get("data")
        except QueryError:
            raise
        except Exception as exc:  # noqa: BLE001 - every failure becomes a plain-words reason
            raise QueryError(explain_http_error("Prometheus", self.base_url, exc, self.token_env)) from exc

    def buildinfo(self) -> dict[str, object]:
        data = self._get("/api/v1/status/buildinfo")
        return data if isinstance(data, dict) else {}

    def range(self, promql: str, start: datetime, end: datetime, step: int) -> list[list[tuple[float, float]]]:
        """Every series of a range query as ``[(unix_ts, value), ...]`` lists."""
        data = self._get("/api/v1/query_range",
                         {"query": promql, "start": start.timestamp(), "end": end.timestamp(), "step": step})
        try:
            result = data["result"]  # type: ignore[index]
            return [[(float(ts), float(v)) for ts, v in series["values"]] for series in result]
        except (KeyError, TypeError, ValueError) as exc:
            raise QueryError(explain_http_error("Prometheus", self.base_url, ValueError(str(exc)))) from exc

    def range_labeled(self, promql: str, start: datetime, end: datetime,
                      step: int) -> list[tuple[dict[str, str], list[tuple[float, float]]]]:
        """Every series of a range query with its labels."""
        data = self._get("/api/v1/query_range",
                         {"query": promql, "start": start.timestamp(), "end": end.timestamp(), "step": step})
        try:
            result = data["result"]  # type: ignore[index]
            return [({str(k): str(v) for k, v in (series.get("metric") or {}).items()},
                     [(float(ts), float(v)) for ts, v in series["values"]]) for series in result]
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise QueryError(explain_http_error("Prometheus", self.base_url, ValueError(str(exc)))) from exc

    def close(self) -> None:
        self.client.close()
