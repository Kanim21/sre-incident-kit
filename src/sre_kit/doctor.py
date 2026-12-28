"""``sre-kit doctor``: check the config, test each connection read-only, run each query once.

Nothing here writes anywhere or contacts a Kubernetes cluster. Each problem is
explained in plain words, with what to do about it.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import httpx

from sre_kit.adapters.prometheus import QueryError, explain_http_error
from sre_kit.config import Config, ConfigError, Endpoint, config_path, load_config
from sre_kit.signals import GROUPS, SignalEvaluator, summarize

Status = Literal["ok", "warn", "fail", "skip"]


@dataclass
class Item:
    area: str
    name: str
    status: Status
    detail: str


def _probe(name: str, endpoint: Endpoint, path: str, *, expect_json: bool = True, client: httpx.Client | None = None,
           ok_detail: str = "reachable") -> Item:
    if not endpoint.url:
        return Item("connections", name, "skip", "not configured (optional)")
    token = endpoint.token()
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    url = endpoint.url.rstrip("/")
    owned = client is None
    client = client or httpx.Client(timeout=endpoint.timeout_seconds)
    try:
        resp = client.get(f"{url}{path}", headers=headers)
        resp.raise_for_status()
        if expect_json:
            resp.json()
        note = ""
        if endpoint.token_env and not token:
            note = f" (no ${endpoint.token_env} set; fine if it needs no login)"
        return Item("connections", name, "ok", f"{ok_detail} at {url}{note}")
    except Exception as exc:  # noqa: BLE001
        return Item("connections", name, "fail", explain_http_error(name, url, exc, endpoint.token_env))
    finally:
        if owned:
            client.close()


def check_config(path: str | Path | None) -> tuple[Config | None, list[Item]]:
    resolved = config_path(path)
    items: list[Item] = []
    try:
        cfg = load_config(path)
    except ConfigError as exc:
        return None, [Item("config", "file", "fail", str(exc))]
    if resolved is None:
        items.append(Item("config", "file", "warn",
                          "no config file found (looked at --config, $SRE_KIT_CONFIG, ./sre-kit.yaml); using defaults. "
                          "Copy config.example.yaml to sre-kit.yaml to start."))
    else:
        items.append(Item("config", "file", "ok", f"{resolved} is valid"))
    if not cfg.services:
        items.append(Item("config", "services", "warn",
                          "no services listed: alerts still become incidents, but signals and rollbacks need services"))
    else:
        items.append(Item("config", "services", "ok", ", ".join(sorted(cfg.services))))
    if not cfg.prometheus.url:
        items.append(Item("config", "prometheus", "fail",
                          "prometheus.url (or $SRE_KIT_PROMETHEUS_URL) is not set; detection and triage need it"))
    return cfg, items


def check_security(cfg: Config) -> list[Item]:
    items = []
    s = cfg.server
    items.append(Item("security", "webhook token", "ok" if s.webhook_token() else "warn",
                      f"${s.webhook_token_env} is set" if s.webhook_token() else
                      f"${s.webhook_token_env} is not set: the webhook only listens on localhost, "
                      "and the Argo CD webhook is off"))
    items.append(Item("security", "dashboard token", "ok" if s.dashboard_token() else "warn",
                      f"${s.dashboard_token_env} is set" if s.dashboard_token() else
                      f"${s.dashboard_token_env} is not set: dashboards only listen on localhost"))
    if s.webhook_token() and s.dashboard_token() and s.webhook_token() == s.dashboard_token():
        items.append(Item("security", "tokens", "fail", "the webhook and dashboard tokens are the same; use two different values"))
    ex = cfg.execution
    if not ex.enabled:
        items.append(Item("execution", "enabled", "ok", "off (the default): mitigations are shown and copied, never run"))
    else:
        problems = []
        if not ex.kube_context:
            problems.append("execution.kube_context is not set (kubectl would use whatever context is current)")
        for tool in ("kubectl", "argocd"):
            if not shutil.which(tool):
                problems.append(f"{tool} is not on PATH")
        items.append(Item("execution", "enabled", "warn" if problems else "ok",
                          "; ".join(problems) if problems else
                          f"on, pinned to context {ex.kube_context}; every run still needs a fresh approval"))
    return items


def check_scans(cfg: Config) -> list[Item]:
    if not cfg.scan.paths:
        return [Item("prevention", "scan folders", "skip", "scan.paths is empty: the Prevention dashboard scans nothing")]
    out = []
    for p in cfg.scan.paths:
        exists = Path(os.path.expanduser(p)).exists()
        out.append(Item("prevention", p, "ok" if exists else "fail", "exists" if exists else "folder does not exist"))
    return out


def check_connections(cfg: Config) -> list[Item]:
    items = [
        _probe("Prometheus", cfg.prometheus, "/api/v1/status/buildinfo"),
        _probe("Loki", cfg.loki, "/loki/api/v1/labels"),
        _probe("Tempo", cfg.tempo, "/api/echo", expect_json=False),
        _probe("Argo CD", cfg.argocd, "/api/version"),
        _probe("Grafana", cfg.grafana, "/api/health"),
    ]
    if cfg.llm.enabled:
        llm = Endpoint(url=cfg.llm.base_url, token_env=cfg.llm.api_key_env, timeout_seconds=min(cfg.llm.timeout_seconds, 10))
        item = _probe("LLM", llm, "/models")
        if item.status == "fail":
            item = Item("connections", "LLM", "warn",
                        item.detail + " Triage still works; explanations use the template instead.")
        items.append(item)
    else:
        items.append(Item("connections", "LLM", "skip", "turned off (llm.enabled: false); template explanations"))
    return items


def check_queries(cfg: Config, prom_ok: bool) -> list[Item]:
    """Run every signal check once and report its state."""
    if not cfg.prometheus.url:
        return [Item("signals", "queries", "skip", "Prometheus is not configured")]
    if not prom_ok:
        return [Item("signals", "queries", "skip", "skipped because Prometheus could not be reached")]
    from sre_kit.adapters.logs import LokiLogs, TempoTraces
    from sre_kit.adapters.prometheus import PromClient
    from sre_kit.signal_sources import LokiSignals, TempoSignals

    e = cfg.prometheus
    prom = PromClient(e.url or "", token=e.token(), token_env=e.token_env, timeout=e.timeout_seconds)
    side = {}
    if cfg.loki.url:
        side["loki"] = LokiSignals(LokiLogs(cfg.loki.url, token=cfg.loki.token(), token_env=cfg.loki.token_env,
                                            timeout=cfg.loki.timeout_seconds), cfg)
    if cfg.tempo.url:
        side["tempo"] = TempoSignals(TempoTraces(cfg.tempo.url, token=cfg.tempo.token(), token_env=cfg.tempo.token_env,
                                                 timeout=cfg.tempo.timeout_seconds, trace_url=cfg.tempo.trace_url), cfg)
    try:
        results = SignalEvaluator(cfg, prom=prom, side=side).evaluate()
    finally:
        prom.close()
    items: list[Item] = []
    titles = dict(GROUPS)
    for g in summarize(results):
        unknown = [r for r in g.checks if r.state == "unknown"]
        off = [r for r in g.checks if r.state == "not_configured"]
        ran = len(g.checks) - len(off)
        if unknown:
            first = unknown[0]
            items.append(Item("signals", titles[g.group], "warn",
                              f"{len(unknown)} of {ran} checks returned Unknown; e.g. {first.check} for {first.service}: "
                              f"{first.reason}"))
        elif ran:
            items.append(Item("signals", titles[g.group], "ok",
                              f"{ran} checks returned data" + (f"; {len(off)} not configured" if off else "")))
        else:
            reason = off[0].reason if off else "no checks"
            items.append(Item("signals", titles[g.group], "skip", f"not configured: {reason}"))
    return items


def run_doctor(path: str | Path | None = None, *, queries: bool = True) -> list[Item]:
    cfg, items = check_config(path)
    if cfg is None:
        return items
    items += check_security(cfg)
    items += check_scans(cfg)
    conns = check_connections(cfg)
    items += conns
    prom_ok = any(i.name == "Prometheus" and i.status == "ok" for i in conns)
    if queries:
        try:
            items += check_queries(cfg, prom_ok)
        except QueryError as exc:
            items.append(Item("signals", "queries", "fail", str(exc)))
    return items
