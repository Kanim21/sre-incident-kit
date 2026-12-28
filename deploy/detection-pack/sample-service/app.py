"""sre-kit sample service: a small HTTP service that the detection pack watches.

Standard library only, so the image is small and there is nothing to pin but Python.

Endpoints (port ``SAMPLE_PORT``, default 8080):

* ``GET /api/order``  the work endpoint: holds a fake database connection, then answers
* ``GET /healthz``     liveness/readiness (always 200 while the process runs)
* ``GET /metrics``     Prometheus text format

It exposes ``http_requests_total{code,method,handler}``,
``http_request_duration_seconds`` (a histogram), ``db_pool_in_use`` and ``db_pool_max``.
It writes one JSON log line per request to stdout and sends one span per request as
OTLP/HTTP JSON to ``OTEL_EXPORTER_OTLP_ENDPOINT`` (when set).

``SAMPLE_MODE`` (the switch ``sre-kit lab break`` flips) is one of:

* ``normal``   fast, no errors
* ``slow``     every request takes 1.5-2.5 s and holds a pool connection that long
* ``failing``  40% of requests answer 500, log an error and mark the span as an error
* ``silent``   requests are still served, but there are no metrics (``/metrics`` answers
               503), no logs and no traces: the service has gone dark
* ``oom``      memory grows by ``SAMPLE_OOM_STEP_MB`` a second until the container limit
               kills it (OOMKilled, then CrashLoopBackOff)

``SAMPLE_ROLE=load`` turns the same image into a load generator that sends
``SAMPLE_LOAD_RPS`` requests a second to ``SAMPLE_TARGET``.
"""

from __future__ import annotations

import json
import os
import random
import secrets
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODES = ("normal", "slow", "failing", "silent", "oom")
BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
POOL_MAX = 10


class Metrics:
    """Counters, one histogram and two gauges, rendered in the Prometheus text format."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: dict[tuple[str, str, str], int] = {}
        self.buckets: dict[tuple[str, str], list[int]] = {}
        self.sums: dict[tuple[str, str], float] = {}
        self.counts: dict[tuple[str, str], int] = {}
        self.pool_in_use = 0

    def observe(self, handler: str, method: str, code: int, seconds: float) -> None:
        with self.lock:
            key = (handler, method, str(code))
            self.requests[key] = self.requests.get(key, 0) + 1
            hkey = (handler, method)
            counts = self.buckets.setdefault(hkey, [0] * len(BUCKETS))
            for i, le in enumerate(BUCKETS):
                if seconds <= le:
                    counts[i] += 1
            self.sums[hkey] = self.sums.get(hkey, 0.0) + seconds
            self.counts[hkey] = self.counts.get(hkey, 0) + 1

    def pool(self, delta: int) -> None:
        with self.lock:
            self.pool_in_use = max(0, min(POOL_MAX, self.pool_in_use + delta))

    def render(self) -> str:
        out = ["# HELP http_requests_total Requests served.", "# TYPE http_requests_total counter"]
        with self.lock:
            for (handler, method, code), n in sorted(self.requests.items()):
                out.append(f'http_requests_total{{handler="{handler}",method="{method}",code="{code}"}} {n}')
            out += ["# HELP http_request_duration_seconds Request latency.",
                    "# TYPE http_request_duration_seconds histogram"]
            for (handler, method), counts in sorted(self.buckets.items()):
                labels = f'handler="{handler}",method="{method}"'
                for le, n in zip(BUCKETS, counts):
                    out.append(f'http_request_duration_seconds_bucket{{{labels},le="{le}"}} {n}')
                out.append(f'http_request_duration_seconds_bucket{{{labels},le="+Inf"}} {self.counts[(handler, method)]}')
                out.append(f"http_request_duration_seconds_sum{{{labels}}} {self.sums[(handler, method)]:.6f}")
                out.append(f"http_request_duration_seconds_count{{{labels}}} {self.counts[(handler, method)]}")
            out += ["# HELP db_pool_in_use Database connections in use.", "# TYPE db_pool_in_use gauge",
                    f"db_pool_in_use {self.pool_in_use}",
                    "# HELP db_pool_max Database connection pool size.", "# TYPE db_pool_max gauge",
                    f"db_pool_max {POOL_MAX}"]
        return "\n".join(out) + "\n"


class Tracer:
    """Batches one span per request and posts them as OTLP/HTTP JSON every two seconds."""

    def __init__(self, endpoint: str | None, service: str, track: str) -> None:
        self.endpoint = endpoint.rstrip("/") + "/v1/traces" if endpoint else None
        self.service, self.track = service, track
        self.lock = threading.Lock()
        self.spans: list[dict] = []
        self.failures = 0

    def span(self, name: str, start_ns: int, end_ns: int, code: int) -> None:
        if not self.endpoint:
            return
        span = {"traceId": secrets.token_hex(16), "spanId": secrets.token_hex(8), "name": name, "kind": 2,
                "startTimeUnixNano": str(start_ns), "endTimeUnixNano": str(end_ns),
                "attributes": [{"key": "http.response.status_code", "value": {"intValue": str(code)}}],
                "status": {"code": 2, "message": f"HTTP {code}"} if code >= 500 else {"code": 1}}
        with self.lock:
            if len(self.spans) < 5000:
                self.spans.append(span)

    def flush(self) -> None:
        with self.lock:
            spans, self.spans = self.spans, []
        if not spans or not self.endpoint:
            return
        attrs = [{"key": "service.name", "value": {"stringValue": self.service}},
                 {"key": "deployment.track", "value": {"stringValue": self.track}}]
        body = json.dumps({"resourceSpans": [{"resource": {"attributes": attrs},
                                              "scopeSpans": [{"scope": {"name": "sre-kit-sample"}, "spans": spans}]}]})
        req = urllib.request.Request(self.endpoint, data=body.encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                resp.read()
        except OSError as exc:
            self.failures += 1
            if self.failures % 30 == 1:  # say so now and then, not on every batch
                log("warn", "trace export failed", error=str(exc))

    def run(self) -> None:
        while True:
            time.sleep(2)
            self.flush()


STATE: dict = {"mode": "normal", "silent": False}
METRICS = Metrics()
TRACER: Tracer | None = None


def log(level: str, msg: str, **fields: object) -> None:
    if STATE["silent"]:
        return
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "level": level, "msg": msg, **fields}
    sys.stdout.write(json.dumps(rec) + "\n")
    sys.stdout.flush()


class Handler(BaseHTTPRequestHandler):
    server_version = "sre-kit-sample"

    def log_message(self, fmt: str, *args: object) -> None:  # the JSON log line replaces the default
        return

    def _send(self, code: int, body: str, ctype: str = "application/json") -> None:
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            self._send(200, '{"ok":true}')
        elif path == "/metrics":
            if STATE["silent"]:
                self._send(503, "metrics are switched off (SAMPLE_MODE=silent)\n", "text/plain")
            else:
                self._send(200, METRICS.render(), "text/plain; version=0.0.4")
        elif path == "/api/order":
            self._order()
        else:
            self._send(404, '{"error":"not found"}')

    def _order(self) -> None:
        mode = STATE["mode"]
        start, t0 = time.time_ns(), time.monotonic()
        METRICS.pool(+1)
        try:
            time.sleep(random.uniform(1.5, 2.5) if mode == "slow" else random.uniform(0.005, 0.04))
            code = 500 if mode == "failing" and random.random() < 0.4 else 200
        finally:
            METRICS.pool(-1)
        self._send(code, '{"error":"database timeout"}' if code == 500 else '{"order":"ok"}')
        seconds = time.monotonic() - t0
        if STATE["silent"]:
            return
        METRICS.observe("/api/order", "GET", code, seconds)
        if TRACER:
            TRACER.span("GET /api/order", start, time.time_ns(), code)
        if code >= 500:
            log("error", "order failed: database timeout", code=code, duration_ms=round(seconds * 1000))
        else:
            log("info", "order ok", code=code, duration_ms=round(seconds * 1000))


def grow_memory(step_mb: int) -> None:
    """``oom`` mode: keep allocating (and touching) memory until the kernel kills the process."""
    hoard: list[bytearray] = []
    while True:
        hoard.append(bytearray(os.urandom(1)) * (step_mb * 1024 * 1024))
        log("warn", "memory growing", held_mb=len(hoard) * step_mb)
        time.sleep(1)


def load(target: str, rps: float) -> None:
    """``SAMPLE_ROLE=load``: steady traffic, a few requests in flight at once."""
    log("info", "load generator started", target=target, rps=rps)

    def one() -> None:
        try:
            with urllib.request.urlopen(target, timeout=10) as resp:
                resp.read()
        except OSError:
            pass  # errors are the sample service's to report, not the load generator's

    while True:
        threading.Thread(target=one, daemon=True).start()
        time.sleep(1 / rps)


def main() -> None:
    global TRACER
    if os.environ.get("SAMPLE_ROLE", "serve") == "load":
        load(os.environ.get("SAMPLE_TARGET", "http://sample:8080/api/order"),
             float(os.environ.get("SAMPLE_LOAD_RPS", "5")))
        return
    mode = os.environ.get("SAMPLE_MODE", "normal")
    if mode not in MODES:
        sys.exit(f"SAMPLE_MODE must be one of {', '.join(MODES)}, not {mode!r}")
    STATE["mode"], STATE["silent"] = mode, mode == "silent"
    service = os.environ.get("SAMPLE_SERVICE", "sample")
    TRACER = Tracer(os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"), service, os.environ.get("SAMPLE_TRACK", "stable"))
    threading.Thread(target=TRACER.run, daemon=True).start()
    if mode == "oom":
        threading.Thread(target=grow_memory, args=(int(os.environ.get("SAMPLE_OOM_STEP_MB", "16")),),
                         daemon=True).start()
    port = int(os.environ.get("SAMPLE_PORT", "8080"))
    log("info", "sample service started", mode=mode, port=port)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
