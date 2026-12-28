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
