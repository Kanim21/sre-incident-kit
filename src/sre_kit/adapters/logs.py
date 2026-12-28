"""Read-only log and trace backends behind small interfaces (Loki and Tempo built in).

This tool never stores logs or traces. Triage pulls error lines for the incident and
baseline windows, groups them by pattern, and keeps only redacted patterns, counts and
one redacted example each. Traces are kept as ids, root names, durations and links.
Add another backend by implementing :class:`LogsBackend` or :class:`TracesBackend`.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from string import Template
from typing import Protocol

import httpx

from sre_kit.adapters.prometheus import QueryError, explain_http_error
from sre_kit.models import AnalysisWindows, LogEvidence, LogPattern, TraceEvidence, TraceRef
from sre_kit.redact import log_pattern, redact

#: LogQL line filter for error-looking lines
ERROR_FILTER = '|~ "(?i)(error|exception|panic|fatal|failed|timeout|refused|denied)"'
DEFAULT_LOG_SELECTOR = '{namespace="${namespace}", app="${service}"}'


class LogsBackend(Protocol):
    """Anything that can return raw error lines for a stream selector and time range."""

    name: str

    def error_lines(self, selector: str, start: datetime, end: datetime, limit: int) -> list[str]:
        """Error lines (newest first), at most ``limit``. Raises QueryError with a plain reason."""
        ...

    def error_count(self, selector: str, start: datetime, end: datetime, step: int) -> list[tuple[float, float]]:
        """``(unix_ts, error lines per step)`` samples. Raises QueryError."""
        ...


class TracesBackend(Protocol):
    """Anything that can search for failed or slow traces of a service."""

    name: str

    def search(self, service: str, start: datetime, end: datetime, *, kind: str, slow_ms: float,
               limit: int) -> list[TraceRef]:
        """Failed (``kind="error"``) or slow traces. Raises QueryError."""
        ...


def _ns(ts: datetime) -> int:
    return int(ts.timestamp() * 1_000_000_000)


class _Http:
    product = "service"

    def __init__(self, base_url: str, *, token: str | None, token_env: str | None, timeout: float,
                 client: httpx.Client | None) -> None:
        self.base_url = base_url.rstrip("/")
        self.token_env = token_env
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self.client = client or httpx.Client(timeout=timeout, headers=headers)

    def get(self, path: str, params: dict[str, object] | None = None) -> object:
        try:
            resp = self.client.get(f"{self.base_url}{path}", params=params)
            resp.raise_for_status()
            return resp.json() if "json" in resp.headers.get("content-type", "json") else resp.text
        except Exception as exc:  # noqa: BLE001
            raise QueryError(explain_http_error(self.product, self.base_url, exc, self.token_env)) from exc


class LokiLogs(_Http):
    """Grafana Loki (``/loki/api/v1/query_range``)."""

    name = "loki"
    product = "Loki"

    def __init__(self, base_url: str, *, token: str | None = None, token_env: str | None = None,
                 timeout: float = 10.0, client: httpx.Client | None = None) -> None:
        super().__init__(base_url, token=token, token_env=token_env, timeout=timeout, client=client)

    def _result(self, body: object, want: str) -> list[dict[str, object]]:
        try:
            data = body["data"]  # type: ignore[index]
            if body.get("status") != "success" or data["resultType"] != want:  # type: ignore[union-attr]
                raise ValueError(f"expected {want} result")
            return list(data["result"])
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise QueryError(explain_http_error("Loki", self.base_url, ValueError(str(exc)))) from exc

    def error_lines(self, selector: str, start: datetime, end: datetime, limit: int) -> list[str]:
        body = self.get("/loki/api/v1/query_range", {
            "query": f"{selector} {ERROR_FILTER}", "start": _ns(start), "end": _ns(end),
            "limit": limit, "direction": "backward"})
        lines: list[str] = []
        for stream in self._result(body, "streams"):
            for value in stream.get("values", []):  # type: ignore[union-attr]
                if isinstance(value, list) and len(value) >= 2:
                    lines.append(str(value[1]))
        return lines[:limit]

    def error_count(self, selector: str, start: datetime, end: datetime, step: int) -> list[tuple[float, float]]:
        body = self.get("/loki/api/v1/query_range", {
            "query": f"sum(count_over_time({selector} {ERROR_FILTER} [{step}s]))",
            "start": _ns(start), "end": _ns(end), "step": step})
        result = self._result(body, "matrix")
        if not result:
            return []  # Loki answered: no error lines in range
        try:
            return [(float(ts), float(v)) for ts, v in result[0]["values"]]  # type: ignore[index, union-attr]
        except (KeyError, TypeError, ValueError) as exc:
            raise QueryError(explain_http_error("Loki", self.base_url, ValueError(str(exc)))) from exc


class TempoTraces(_Http):
    """Grafana Tempo search API with TraceQL (``/api/search``)."""

    name = "tempo"
    product = "Tempo"

    def __init__(self, base_url: str, *, token: str | None = None, token_env: str | None = None,
                 timeout: float = 10.0, trace_url: str | None = None, client: httpx.Client | None = None) -> None:
        super().__init__(base_url, token=token, token_env=token_env, timeout=timeout, client=client)
        self.trace_url = trace_url

    @staticmethod
    def traceql(service: str, kind: str, slow_ms: float) -> str:
        cond = "status = error" if kind == "error" else f"duration > {int(slow_ms)}ms"
        return f'{{ resource.service.name = "{service}" && {cond} }}'

    def link(self, trace_id: str) -> str:
        if self.trace_url:
            return Template(self.trace_url).safe_substitute(trace_id=trace_id)
        return f"{self.base_url}/api/traces/{trace_id}"

    def search(self, service: str, start: datetime, end: datetime, *, kind: str, slow_ms: float,
               limit: int) -> list[TraceRef]:
        body = self.get("/api/search", {"q": self.traceql(service, kind, slow_ms), "start": int(start.timestamp()),
                                        "end": int(end.timestamp()), "limit": limit})
        try:
            raw = body.get("traces") or []  # type: ignore[union-attr]
            out: list[TraceRef] = []
            for t in raw[:limit]:
                tid = str(t["traceID"])
                if not tid.isalnum():
                    continue  # never build a link from an odd id
                started = t.get("startTimeUnixNano")
                out.append(TraceRef(
                    trace_id=tid, root=redact(f"{t.get('rootServiceName', '')} {t.get('rootTraceName', '')}".strip())[:200],
                    duration_ms=float(t["durationMs"]) if t.get("durationMs") is not None else None,
                    started_at=datetime.fromtimestamp(int(started) / 1e9, UTC) if started else None,
                    kind="error" if kind == "error" else "slow", url=self.link(tid)))
            return out
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise QueryError(explain_http_error("Tempo", self.base_url, ValueError(str(exc)))) from exc


def log_selector(template: str | None, service: str, namespace: str) -> str:
    return Template(template or DEFAULT_LOG_SELECTOR).safe_substitute(service=service, namespace=namespace)


def collect_log_evidence(backend: LogsBackend, selector: str, windows: AnalysisWindows, *,
                         limit: int = 2000, top: int = 10) -> LogEvidence:
    """Error-log counts by pattern in the incident window against the baseline window."""
    query = f"{selector} {ERROR_FILTER}"
    try:
        now = backend.error_lines(selector, windows.incident_start, windows.incident_end, limit)
        before = backend.error_lines(selector, windows.baseline_start, windows.baseline_end, limit)
    except QueryError as exc:
        return LogEvidence(state="unknown", backend=backend.name, query=query, reason=str(exc))
    counts: Counter[str] = Counter()
    examples: dict[str, str] = {}
    for line in now:
        pat = log_pattern(line)
        counts[pat] += 1
        examples.setdefault(pat, redact(line.strip())[:300])
    base = Counter(log_pattern(line) for line in before)
    scale = ((windows.incident_end - windows.incident_start).total_seconds()
             / max(1.0, (windows.baseline_end - windows.baseline_start).total_seconds()))
    expected = len(before) * scale
    fired = len(now) >= 5 and len(now) >= 3 * expected + 1
    truncated = len(now) >= limit or len(before) >= limit
    patterns = [LogPattern(pattern=p, count=c, baseline_count=base.get(p, 0), example=examples[p])
                for p, c in sorted(counts.items(), key=lambda kv: (-(kv[1] - base.get(kv[0], 0) * scale), kv[0]))[:top]]
    reason = (f"{len(now)} error lines in the incident window vs {len(before)} in the baseline "
              f"({expected:.0f} expected for the same length)") + ("; counts are capped (lower bound)" if truncated else "")
    return LogEvidence(state="fired" if fired else "quiet", backend=backend.name, query=query, reason=reason,
                       total=len(now), baseline_total=len(before), truncated=truncated, patterns=patterns)


def collect_trace_evidence(backend: TracesBackend, service: str, windows: AnalysisWindows, *,
                           slow_ms: float, limit: int = 10) -> TraceEvidence:
    """Failed and slow traces of ``service`` in the incident window, with links."""
    query = TempoTraces.traceql(service, "error", slow_ms) + " / " + TempoTraces.traceql(service, "slow", slow_ms)
    try:
        failed = backend.search(service, windows.incident_start, windows.incident_end, kind="error",
                                slow_ms=slow_ms, limit=limit)
        slow = backend.search(service, windows.incident_start, windows.incident_end, kind="slow",
                              slow_ms=slow_ms, limit=limit)
    except QueryError as exc:
        return TraceEvidence(state="unknown", backend=backend.name, query=query, reason=str(exc))
    traces = failed + [t for t in slow if t.trace_id not in {f.trace_id for f in failed}]
    reason = f"{len(failed)} failed and {len(slow)} slow (> {slow_ms:.0f} ms) traces in the incident window"
    return TraceEvidence(state="fired" if traces else "quiet", backend=backend.name, query=query, reason=reason,
                         traces=traces)
