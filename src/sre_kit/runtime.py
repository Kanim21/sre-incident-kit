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
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from sre_kit.adapters.changes import ChangeStore
from sre_kit.adapters.logs import LogsBackend, LokiLogs, TempoTraces, TracesBackend
from sre_kit.adapters.prometheus import MetricFrame, MetricsSource, PromClient, PrometheusMetricsSource
from sre_kit.config import Config, load_config
from sre_kit.demo import DemoLogs, DemoTraces, demo_config, demo_metrics, demo_scope, demo_store
from sre_kit.llm import LLMClient, LLMConfig
from sre_kit.paths import fixtures_dir, state_dir
from sre_kit.models import EvidenceBundle
from sre_kit.signal_sources import ArgoPoller, SignalEngine
from sre_kit.stages.s1_detect import triage_incident
from sre_kit.stages.s2_evidence import PromScope
from sre_kit.stages.s2_triage import TriageConfig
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
    _changes_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _engine: SignalEngine | None = field(default=None, repr=False)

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
                                       timeout=self.config.prometheus.timeout_seconds,
                                       queries=self.config.prometheus.triage_queries or None)

    def logs(self) -> LogsBackend | None:
        """Loki, when configured (demo: none)."""
        if self.demo or not self.config.loki.url:
            return None
        e = self.config.loki
        if e.api == "opensearch":
            from sre_kit.adapters.otel import OpenSearchLogs

            return OpenSearchLogs(e.url, index=e.index, service_field=e.service_field, token=e.token(),
                                  token_env=e.token_env, timeout=e.timeout_seconds)
        return LokiLogs(e.url, token=e.token(), token_env=e.token_env, timeout=e.timeout_seconds)

    def traces(self) -> TracesBackend | None:
        """Tempo, when configured (demo: none)."""
        if self.demo or not self.config.tempo.url:
            return None
        e = self.config.tempo
        if e.api == "jaeger":
            from sre_kit.adapters.otel import JaegerTraces

            return JaegerTraces(e.url, token=e.token(), token_env=e.token_env, timeout=e.timeout_seconds,
                                trace_url=e.trace_url)
        return TempoTraces(e.url, token=e.token(), token_env=e.token_env, timeout=e.timeout_seconds,
                           trace_url=e.trace_url)

    def prom(self) -> PromClient | None:
        """Read-only Prometheus client for detection signals (None when not configured)."""
        if self.demo or not self.prometheus_url:
            return None
        e = self.config.prometheus
        return PromClient(self.prometheus_url, token=e.token(), token_env=e.token_env, timeout=e.timeout_seconds)

    def signal_engine(self) -> SignalEngine:
        """The detection signal engine (cached per process)."""
        if self._engine is None:
            argo = self.config.argocd
            poller = (ArgoPoller(argo.url, token=argo.token(), token_env=argo.token_env, timeout=argo.timeout_seconds)
                      if argo.url and not self.demo else None)
            self._engine = SignalEngine(self.config, self.store, demo=self.demo, prom=self.prom(), logs=self.logs(),
                                        traces=self.traces(), argo_poller=poller,
                                        argo_webhook=bool(self.config.server.webhook_token()) and not self.demo)
        return self._engine

    def triage(self, incident_id: str, *, actor: str | None = None, cfg: TriageConfig | None = None,
               llm: bool = True) -> EvidenceBundle | None:
        """Triage a saved incident with every configured source.

        The nine signal groups are evaluated at the alert time (what was failing when it
        fired); a failure there leaves the Symptom tile unknown with the reason. Demo mode
        uses the demo logs, traces and scope, and never anything live.
        """
        rec = self.store.find_incident(incident_id)
        detection, detection_error = None, None
        if rec is not None:
            try:
                detection = self.signal_engine().evaluate(rec.incident.started_at)
            except Exception as exc:  # noqa: BLE001 - one source failing must not stop triage
                detection_error = f"signal evaluation failed: {type(exc).__name__}: {exc}"
        if self.demo:
            logs, traces, scope = DemoLogs(), DemoTraces(), demo_scope()
        else:
            prom = self.prom()
            logs, traces, scope = self.logs(), self.traces(), PromScope(prom) if prom else None
        return triage_incident(self.store, incident_id, self.metrics(), self.changes(),
                               llm=self.llm() if llm else None, cfg=cfg, config=self.config, actor=actor,
                               logs=logs, traces=traces, detection=detection, detection_error=detection_error,
                               scope=scope)

    def changes(self) -> ChangeStore:
        """The change-event store (demo: re-seeded with the demo events once per process)."""
        with self._changes_lock:
            if self._changes is None:
                if self.demo:
                    self._changes = demo_store(self.state / "demo")
                else:
                    self._changes = ChangeStore(self.state / "changes.db")
            return self._changes

    def cluster_facts(self):  # noqa: ANN201 - ClusterFacts
        """Read-only facts about rollback targets: the demo cluster fixture, or kubectl and Argo CD.

        kubectl reads always name ``execution.kube_context``; with none set every read is
        Unknown with that reason, so the kit never falls back to the current context.
        """
        from sre_kit.adapters.cluster import ArgoReader, DemoFacts, KubectlReader, LiveFacts

        if self.demo:
            return DemoFacts(fixtures_dir() / "demo_cluster.json")
        argo = self.config.argocd
        reader = ArgoReader(argo.url, token=argo.token(), timeout=argo.timeout_seconds) if argo.url else None
        return LiveFacts(KubectlReader(self.config.execution.kube_context, timeout=10), reader)

    def github(self):  # noqa: ANN201 - GitHubClient | None
        """GitHub for draft revert PRs: an in-process fake in demo mode; None without a token."""
        import json as _json

        from sre_kit.adapters.github import GitHubClient, fixture_transport

        if self.demo:
            data = _json.loads((fixtures_dir() / "demo_github.json").read_text())
            return GitHubClient("https://api.github.invalid", token=None, transport=fixture_transport(data))
        gh = self.config.github
        token = gh.token()
        if not gh.url or not token:
            return None
        return GitHubClient(gh.url, token=token, timeout=gh.timeout_seconds)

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
