"""Stage 1 - Detect: parse Alertmanager webhooks for multi-window burn-rate alerts.

Burn-rate routing follows the SRE Workbook defaults for a 30-day SLO:
``>= 14.4x`` (1h/5m windows, 2% of budget per hour) pages; ``>= 6x`` (6h/30m windows,
5% of budget in 6h) opens a ticket. Burn rate is read from the ``burn_rate`` label or
annotation, then from an ``NNx`` token in the alert name/summary, then inferred from
the long window, and finally from the ``severity`` label.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from sre_kit.adapters.changes import ChangeStore
from sre_kit.adapters.prometheus import MetricsSource
from sre_kit.llm import LLMClient
from sre_kit.models import EvidenceBundle, Incident, Severity
from sre_kit.stages.s2_triage import TriageConfig, triage

PAGE_BURN_RATE = 14.4
TICKET_BURN_RATE = 6.0
SLO_PERIOD_DAYS = 30

_BURN_TOKEN = re.compile(r"(\d+(?:\.\d+)?)\s*x\b", re.IGNORECASE)
_WINDOW_BURN = {"1h": PAGE_BURN_RATE, "6h": TICKET_BURN_RATE}
_SERVICE_LABELS = ("service", "app", "job", "app_kubernetes_io_name")


class AlertmanagerAlert(BaseModel):
    """One alert inside an Alertmanager webhook (v4)."""

    status: str
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)
    startsAt: datetime
    endsAt: datetime | None = None
    fingerprint: str | None = None
    generatorURL: str | None = None


class AlertmanagerWebhook(BaseModel):
    """Alertmanager webhook payload (only the fields we use)."""

    version: str = "4"
    status: str
    receiver: str | None = None
    commonLabels: dict[str, str] = Field(default_factory=dict)
    commonAnnotations: dict[str, str] = Field(default_factory=dict)
    alerts: list[AlertmanagerAlert]


def parse_burn_rate(labels: dict[str, str], annotations: dict[str, str]) -> float | None:
    """Extract the burn-rate multiple, or None if it cannot be determined."""
    for source in (labels, annotations):
        raw = source.get("burn_rate")
        if raw:
            try:
                return float(raw.rstrip("xX"))
            except ValueError:
                pass
    for text in (labels.get("alertname", ""), annotations.get("summary", "")):
        match = _BURN_TOKEN.search(text)
        if match:
            return float(match.group(1))
    window = labels.get("long_window")
    if window in _WINDOW_BURN:
        return _WINDOW_BURN[window]
    return None


def classify(burn_rate: float | None, severity_label: str | None) -> Severity:
    """Route by burn rate when known, else trust the severity label."""
    if burn_rate is not None:
        if burn_rate >= PAGE_BURN_RATE:
            return Severity.PAGE
        if burn_rate >= TICKET_BURN_RATE:
            return Severity.TICKET
        return Severity.INFO
    label = (severity_label or "").lower()
    if label in {"page", "critical"}:
        return Severity.PAGE
    if label in {"ticket", "warning"}:
        return Severity.TICKET
    return Severity.INFO


def budget_consumed_pct(burn_rate: float | None, minutes: float, slo_days: int = SLO_PERIOD_DAYS) -> float | None:
    """Percent of the SLO-period error budget consumed by burning at ``burn_rate`` for ``minutes``."""
    if burn_rate is None:
        return None
    return burn_rate * (minutes / 60) / (slo_days * 24) * 100


def incident_id(service: str, started_at: datetime) -> str:
    """Stable id: ``INC-YYYYMMDD-HHMM-<service>``."""
    return f"INC-{started_at:%Y%m%d-%H%M}-{service}"


def parse_webhook(payload: dict[str, Any] | AlertmanagerWebhook) -> list[Incident]:
    """Turn a webhook into incidents: one per firing alert, deduplicated by (service, start)."""
    hook = payload if isinstance(payload, AlertmanagerWebhook) else AlertmanagerWebhook.model_validate(payload)
    incidents: dict[str, Incident] = {}
    for alert in hook.alerts:
        if alert.status != "firing":
            continue
        labels = {**hook.commonLabels, **alert.labels}
        annotations = {**hook.commonAnnotations, **alert.annotations}
        service = next((labels[k] for k in _SERVICE_LABELS if labels.get(k)), None)
        if not service:
            continue
        burn = parse_burn_rate(labels, annotations)
        inc = Incident(
            id=incident_id(service, alert.startsAt),
            service=service,
            namespace=labels.get("namespace", "default"),
            alertname=labels.get("alertname", "unknown"),
            severity=classify(burn, labels.get("severity")),
            burn_rate=burn,
            long_window=labels.get("long_window"),
            short_window=labels.get("short_window"),
            slo=labels.get("slo"),
            started_at=alert.startsAt,
            summary=annotations.get("summary"),
            labels=labels,
        )
        existing = incidents.get(inc.id)
        if existing is None or (inc.burn_rate or 0) > (existing.burn_rate or 0):
            incidents[inc.id] = inc
    return list(incidents.values())


def actionable(incidents: list[Incident]) -> list[Incident]:
    """Incidents worth triaging (page or ticket), most severe first."""
    order = {Severity.PAGE: 0, Severity.TICKET: 1}
    return sorted((i for i in incidents if i.severity in order), key=lambda i: order[i.severity])


def handle_webhook(
    payload: dict[str, Any],
    metrics: MetricsSource,
    changes: ChangeStore,
    out_dir: Path,
    *,
    llm: LLMClient | None = None,
    cfg: TriageConfig | None = None,
) -> list[EvidenceBundle]:
    """Stage 1 -> Stage 2: parse the webhook, triage each page/ticket incident, save bundles."""
    bundles: list[EvidenceBundle] = []
    for inc in actionable(parse_webhook(payload)):
        bundle = triage(inc, metrics, changes, llm=llm, cfg=cfg)
        bundle.save(out_dir)
        bundles.append(bundle)
    return bundles
