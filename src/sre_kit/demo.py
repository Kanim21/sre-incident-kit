"""Wiring for ``--demo`` mode: fixture metrics plus a freshly seeded SQLite change store."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sre_kit.adapters.changes import ChangeStore, load_changes_file
from sre_kit.adapters.prometheus import FixtureMetricsSource
from sre_kit.config import Config
from sre_kit.models import TraceRef
from sre_kit.paths import fixtures_dir
from sre_kit.stages.s2_evidence import FixtureScope

#: when the demo's 401 spike begins (matches demo_metrics.json)
DEMO_ONSET = datetime(2026, 11, 17, 13, 57, tzinfo=timezone.utc)
DEMO_SERVICE = "checkout"


def demo_alert() -> dict[str, Any]:
    """The demo Alertmanager webhook payload."""
    return json.loads((fixtures_dir() / "demo_alert.json").read_text())


def demo_metrics() -> FixtureMetricsSource:
    """The demo metrics source (checkout, 401 spike from 13:57Z)."""
    return FixtureMetricsSource.from_file(fixtures_dir() / "demo_metrics.json")


def demo_store(state: Path) -> ChangeStore:
    """A SQLite change store under ``state`` reset to the demo change events."""
    store = ChangeStore(state / "demo-changes.db")
    store.clear()
    store.add(load_changes_file(fixtures_dir() / "demo_changes.json"))
    return store


def demo_config() -> Config:
    """The demo configuration (services checkout/search/payments in namespace shop).

    Environment variables are deliberately not applied: demo mode never talks to a
    real Prometheus, Argo CD or LLM, whatever the shell has set.
    """
    import yaml

    from sre_kit.config import parse_config

    path = fixtures_dir() / "demo-config.yaml"
    config = parse_config(yaml.safe_load(path.read_text()), source=str(path), env=False)
    config.execution.enabled = False
    return config


def demo_scope() -> FixtureScope:
    """The demo scope breakdown (checkout: one cluster, two routes and two pods affected)."""
    data = json.loads((fixtures_dir() / "demo_scope.json").read_text())
    data.pop("_comment", None)
    return FixtureScope(data)


def _minutes(start: datetime, end: datetime) -> list[datetime]:
    t = start.replace(second=0, microsecond=0)
    if t < start:
        t += timedelta(minutes=1)
    out = []
    while t < end:
        out.append(t)
        t += timedelta(minutes=1)
    return out


class DemoLogs:
    """Synthetic error logs for checkout: a timeout now and then, 401s from the onset on."""

    name = "demo logs"

    def _lines(self, selector: str, start: datetime, end: datetime) -> list[tuple[datetime, str]]:
        if f'app="{DEMO_SERVICE}"' not in selector:
            return []
        out: list[tuple[datetime, str]] = []
        for t in _minutes(start, end):
            if t.minute % 4 == 0:
                out.append((t, f"{t:%H:%M:%S} WARN upstream timeout calling payments after 2000ms"))
            if t >= DEMO_ONSET:
                for i in range(6):
                    out.append((t, f"{t:%H:%M}:{i * 9:02d} ERROR auth: JWT signature invalid for key id "
                                   f"k-{20 + i} (401 Unauthorized)"))
                if t.minute % 2 == 0:
                    out.append((t, f"{t:%H:%M:%S} ERROR payment session refused: upstream returned 401"))
        return out

    def error_lines(self, selector: str, start: datetime, end: datetime, limit: int) -> list[str]:
        return [line for _, line in self._lines(selector, start, end)][:limit]

    def error_count(self, selector: str, start: datetime, end: datetime, step: int) -> list[tuple[float, float]]:
        buckets: dict[float, float] = {}
        for t, _ in self._lines(selector, start, end):
            key = t.timestamp() - (t.timestamp() - start.timestamp()) % step
            buckets[key] = buckets.get(key, 0) + 1
        return sorted(buckets.items())


class DemoTraces:
    """Synthetic traces for checkout: failed POST /api/checkout traces from the onset on."""

    name = "demo traces"

    def search(self, service: str, start: datetime, end: datetime, *, kind: str, slow_ms: float,
               limit: int) -> list[TraceRef]:
        if service != DEMO_SERVICE:
            return []
        out = []
        for i, t in enumerate(m for m in _minutes(start, end) if m >= DEMO_ONSET):
            if kind == "error":
                out.append(TraceRef(trace_id=f"{0x4bf92f3577b34da6 + i:016x}a3ce929d0e0e4736", root="POST /api/checkout",
                                    duration_ms=41.0 + i, started_at=t, kind="error"))
            elif i % 3 == 0:
                out.append(TraceRef(trace_id=f"{0x00f067aa0ba902b7 + i:016x}5f2d1c0a9e8b7c6d", root="POST /api/checkout",
                                    duration_ms=2050.0 + 10 * i, started_at=t, kind="slow"))
        return out[:limit]
