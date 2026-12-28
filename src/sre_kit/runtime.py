"""Shared wiring for the CLI, the webhook API and the six dashboards.

A :class:`Runtime` holds the config, the incident store and the data sources. Demo
mode uses its own database (``<state>/demo/incidents.db``), the bundled fixtures and
the demo config, and can never execute anything. Live mode uses
``<state>/incidents.db`` and imports any old ``<state>/incidents/*.json`` bundles the
first time it opens (the files are left in place).
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from sre_kit.adapters.changes import ChangeStore
from sre_kit.adapters.prometheus import MetricFrame, MetricsSource, PrometheusMetricsSource
from sre_kit.config import Config, load_config
from sre_kit.demo import demo_config, demo_metrics, demo_store
from sre_kit.llm import LLMClient, LLMConfig
from sre_kit.paths import state_dir
from sre_kit.store import IncidentStore


class NotConfigured(RuntimeError):
    """An integration the user has not configured."""


class UnconfiguredMetrics:
    """Metrics source used when Prometheus is not configured: every query fails with the reason."""

    def fetch(self, service: str, namespace: str, start: datetime, end: datetime) -> MetricFrame:
        raise NotConfigured("Prometheus is not configured (set prometheus.url or SRE_KIT_PROMETHEUS_URL)")


def is_loopback(host: str) -> bool:
    """True for addresses that only accept connections from this machine."""
    if host in ("localhost", ""):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


@dataclass
class Runtime:
    """Config, store and sources for one process."""

    config: Config
    store: IncidentStore
    state: Path
    demo: bool = False
    no_llm: bool = False
    prometheus_url: str | None = None
    _changes: ChangeStore | None = field(default=None, repr=False)

    @classmethod
    def open(cls, *, demo: bool = False, state: str | Path | None = None, config_path: str | Path | None = None,
             no_llm: bool = False, prometheus_url: str | None = None) -> Runtime:
        root = state_dir(state)
        if demo:
            (root / "demo").mkdir(parents=True, exist_ok=True)
            return cls(demo_config(), IncidentStore(root / "demo" / "incidents.db"), root, demo=True, no_llm=True)
        config = load_config(config_path)
        store = IncidentStore(root / "incidents.db")
        legacy = root / "incidents"
        if legacy.is_dir():
            store.import_json_dir(legacy)
        url = prometheus_url or config.prometheus.url
        return cls(config, store, root, demo=False, no_llm=no_llm or not config.llm.enabled, prometheus_url=url)

    @property
    def metrics_configured(self) -> bool:
        return self.demo or bool(self.prometheus_url)

    def metrics(self) -> MetricsSource:
        """The metrics source (fixtures in demo mode); unconfigured Prometheus fails every query with the reason."""
        if self.demo:
            return demo_metrics()
        if not self.prometheus_url:
            return UnconfiguredMetrics()
        return PrometheusMetricsSource(self.prometheus_url, token=self.config.prometheus.token(),
                                       timeout=self.config.prometheus.timeout_seconds)

    def changes(self) -> ChangeStore:
        """The change-event store (demo: re-seeded with the demo events once per process)."""
        if self._changes is None:
            if self.demo:
                self._changes = demo_store(self.state / "demo")
            else:
                self._changes = ChangeStore(self.state / "changes.db")
        return self._changes

    def llm(self) -> LLMClient | None:
        """The LLM client, or None (demo mode, --no-llm, or llm.enabled: false)."""
        if self.demo or self.no_llm:
            return None
        llm = self.config.llm
        return LLMClient(LLMConfig(base_url=llm.base_url, model=llm.model, api_key=os.environ.get(llm.api_key_env) if llm.api_key_env else None,
                                   timeout=llm.timeout_seconds))

    def close(self) -> None:
        if self._changes is not None:
            self._changes.close()
        self.store.close()

    def __enter__(self) -> Runtime:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
