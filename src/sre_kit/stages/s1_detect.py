"""Stage 1 - Detect: turn Alertmanager webhooks into saved incidents, then triage them.

Severity: an alert's own ``severity`` label wins when it has one (``page``/``critical``
or ``ticket``/``warning``). The class computed from the burn rate is always kept beside
it. Default burn-rate rules follow Google's SRE Workbook for a 30-day SLO: page at
14.4x (1h/5m) and 6x (6h/30m), ticket at 1x (3d/6h); they are configurable.

Burn rate is read from a ``burn_rate`` label or annotation, then, *only for alerts
identified as burn-rate alerts*, from an ``NNx`` token in the alert name or summary,
then inferred from the long window.

Every webhook is saved before any triage runs. Alerts are deduplicated by fingerprint:
a repeat updates the alert and its incident and never re-triages or erases history.
``resolved`` alerts are recorded on the timeline and mark the alert cleared; a person
still resolves the incident. Alerts whose labels map to no service become "Unmapped"
incidents instead of being dropped.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from sre_kit.adapters.changes import ChangeStore
from sre_kit.adapters.logs import LogsBackend, TracesBackend
from sre_kit.adapters.prometheus import MetricsSource
from sre_kit.config import NAME_RE, DEFAULT_BURN_RULES, BurnRateRule, Config
from sre_kit.llm import LLMClient
from sre_kit.models import EvidenceBundle, Incident, Severity, utcnow
from sre_kit.signals import CheckResult
from sre_kit.stages.s2_evidence import ScopeSource, similar_incidents
from sre_kit.stages.s2_triage import TriageConfig, failed_bundle, triage
from sre_kit.store import IncidentStore

PAGE_BURN_RATE = 14.4
TICKET_BURN_RATE = 1.0
SLO_PERIOD_DAYS = 30
UNMAPPED = "unmapped"

_BURN_TOKEN = re.compile(r"(\d+(?:\.\d+)?)\s*x\b", re.IGNORECASE)
_BURN_ALERT = re.compile(r"burn|error.?budget", re.IGNORECASE)
_SEVERITY_LABELS = {
    "page": Severity.PAGE, "critical": Severity.PAGE, "p1": Severity.PAGE, "sev1": Severity.PAGE,
    "ticket": Severity.TICKET, "warning": Severity.TICKET, "p2": Severity.TICKET, "p3": Severity.TICKET,
    "info": Severity.INFO, "none": Severity.INFO,
}
_ORDER = {Severity.PAGE: 0, Severity.TICKET: 1, Severity.INFO: 2}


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


def is_burn_rate_alert(labels: dict[str, str], annotations: dict[str, str]) -> bool:
    """True when the alert identifies itself as a burn-rate alert."""
    if any(k in labels or k in annotations for k in ("burn_rate", "long_window", "short_window")):
        return True
    return bool(_BURN_ALERT.search(labels.get("alertname", "")) or _BURN_ALERT.search(annotations.get("summary", "")))


def parse_burn_rate(labels: dict[str, str], annotations: dict[str, str],
                    rules: list[BurnRateRule] | None = None) -> float | None:
    """Extract the burn-rate multiple, or None if it cannot be determined."""
    for source in (labels, annotations):
        raw = source.get("burn_rate")
        if raw:
            try:
                return float(raw.rstrip("xX"))
            except ValueError:
                pass
    if is_burn_rate_alert(labels, annotations):
        for text in (labels.get("alertname", ""), annotations.get("summary", "")):
            match = _BURN_TOKEN.search(text)
            if match:
                return float(match.group(1))
    window = labels.get("long_window")
    for rule in rules or DEFAULT_BURN_RULES:
        if window and rule.long_window == window:
            return rule.burn_rate
    return None


def computed_severity(burn_rate: float | None, rules: list[BurnRateRule] | None = None) -> Severity | None:
    """Severity from the burn rate alone (None when the burn rate is unknown)."""
    if burn_rate is None:
        return None
    for rule in sorted(rules or DEFAULT_BURN_RULES, key=lambda r: -r.burn_rate):
        if burn_rate >= rule.burn_rate:
            return rule.severity
    return Severity.INFO


def severity_from_label(label: str | None) -> Severity | None:
    """Map a ``severity`` label to a Severity (None when absent or unrecognized)."""
    return _SEVERITY_LABELS.get((label or "").strip().lower())


def classify(burn_rate: float | None, severity_label: str | None,
             rules: list[BurnRateRule] | None = None) -> Severity:
    """The alert's own severity label wins; otherwise route by burn rate; otherwise info."""
    return severity_from_label(severity_label) or computed_severity(burn_rate, rules) or Severity.INFO


def budget_consumed_pct(burn_rate: float | None, minutes: float, slo_days: int = SLO_PERIOD_DAYS) -> float | None:
    """Percent of the SLO-period error budget consumed by burning at ``burn_rate`` for ``minutes``."""
    if burn_rate is None:
        return None
    return burn_rate * (minutes / 60) / (slo_days * 24) * 100


def incident_id(service: str, started_at: datetime) -> str:
    """Stable id: ``INC-YYYYMMDD-HHMM-<service>``."""
    return f"INC-{started_at:%Y%m%d-%H%M}-{service}"


def alert_fingerprint(alert: AlertmanagerAlert, labels: dict[str, str]) -> str:
    """Alertmanager's fingerprint, or a stable hash of the labels when it is missing."""
    if alert.fingerprint:
        return alert.fingerprint
    return hashlib.sha256(json.dumps(labels, sort_keys=True).encode()).hexdigest()[:16]


#: service names accepted from alert labels (anything else becomes Unmapped)
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")


def _incident(alert: AlertmanagerAlert, hook: AlertmanagerWebhook, config: Config) -> Incident:
    labels = {**hook.commonLabels, **alert.labels}
    annotations = {**hook.commonAnnotations, **alert.annotations}
    mapping = config.alert_mapping
    rules = mapping.burn_rate_rules
    service = mapping.service_for(labels)
    # labels are untrusted and the service/namespace end up inside PromQL: only plain names pass
    if service is not None and not SAFE_NAME.match(service):
        service = None
    unmapped = service is None
    service = service or UNMAPPED
    namespace = labels.get("namespace")
    if not namespace or not NAME_RE.match(namespace):
        namespace = config.namespace_for(service)
    fingerprint = alert_fingerprint(alert, labels)
    burn = parse_burn_rate(labels, annotations, rules)
    computed = computed_severity(burn, rules)
    labeled = severity_from_label(labels.get("severity")) if mapping.respect_severity_label else None
    severity, source = (labeled, "label") if labeled else ((computed, "burn_rate") if computed else (Severity.INFO, "default"))
    base_id = incident_id(service, alert.startsAt)
    return Incident(
        id=f"{base_id}-{fingerprint[:6]}" if unmapped else base_id,
        service=service,
        namespace=namespace,
        alertname=labels.get("alertname", "unknown"),
        severity=severity,
        computed_severity=computed,
        severity_source=source,  # type: ignore[arg-type]
        burn_rate=burn,
        long_window=labels.get("long_window"),
        short_window=labels.get("short_window"),
        slo=labels.get("slo"),
        started_at=alert.startsAt,
        summary=annotations.get("summary"),
        labels=labels,
        unmapped=unmapped,
        fingerprint=fingerprint,
    )


def _hook(payload: dict[str, Any] | AlertmanagerWebhook) -> AlertmanagerWebhook:
    return payload if isinstance(payload, AlertmanagerWebhook) else AlertmanagerWebhook.model_validate(payload)


def parse_webhook(payload: dict[str, Any] | AlertmanagerWebhook, *, config: Config | None = None) -> list[Incident]:
    """Firing alerts as incidents, one per service (unmapped alerts each get their own)."""
    hook, config = _hook(payload), config or Config()
    incidents: dict[str, Incident] = {}
    for alert in hook.alerts:
        if alert.status != "firing":
            continue
        inc = _incident(alert, hook, config)
        existing = incidents.get(inc.id)
        if existing is None or _ORDER[inc.severity] < _ORDER[existing.severity] or (
            inc.severity is existing.severity and (inc.burn_rate or 0) > (existing.burn_rate or 0)
        ):
            incidents[inc.id] = inc
    return list(incidents.values())


def actionable(incidents: list[Incident]) -> list[Incident]:
    """Incidents worth opening (page or ticket), most severe first."""
    order = {Severity.PAGE: 0, Severity.TICKET: 1}
    return sorted((i for i in incidents if i.severity in order), key=lambda i: order[i.severity])


@dataclass
class IngestResult:
    """What one webhook delivery did."""

    created: list[Incident] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    resolved: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def _attach_target(store: IncidentStore, inc: Incident) -> str | None:
    """The open incident a new alert belongs to: same service, or for unmapped alerts the same alertname."""
    if inc.unmapped:
        for rec in store.list_incidents(status="active", service=UNMAPPED):
            if rec.incident.alertname == inc.alertname:
                return rec.id
        return None
    rec = store.open_incident_for(inc.service)
    return rec.id if rec else None


def _unique_id(store: IncidentStore, base: str) -> str:
    candidate, n = base, 2
    while store.find_incident(candidate) is not None:
        candidate, n = f"{base}-{n}", n + 1
    return candidate


def ingest_webhook(payload: dict[str, Any] | AlertmanagerWebhook, store: IncidentStore, *,
                   config: Config | None = None) -> IngestResult:
    """Save every alert in the webhook. No triage runs here, so nothing can be lost to a triage failure."""
    hook, config = _hook(payload), config or Config()
    result = IngestResult()
    for alert in hook.alerts:
        inc = _incident(alert, hook, config)
        firing = alert.status == "firing"
        known = store.get_alert(inc.fingerprint or "")
        if known is not None:
            rec = store.get_incident(known.incident_id)
            updated = store.touch_alert(known.fingerprint, status=alert.status, ends_at=alert.endsAt,
                                        labels=inc.labels, annotations={**hook.commonAnnotations, **alert.annotations},
                                        cleared=not firing)
            if not firing and known.cleared_at is None:
                store.add_timeline(rec.id, "alert_resolved", f"Alert {inc.alertname} resolved in Alertmanager "
                                   "(the incident stays open until a person resolves it)",
                                   ts=alert.endsAt or utcnow(), data={"fingerprint": known.fingerprint})
                result.resolved.append(rec.id)
            elif firing and known.cleared_at is not None:
                store.add_timeline(rec.id, "alert_refired", f"Alert {inc.alertname} is firing again",
                                   data={"fingerprint": known.fingerprint})
            _maybe_escalate(store, rec.id, inc)
            cleared = all(a.cleared_at is not None for a in store.alerts(rec.id))
            if cleared != rec.alert_cleared:
                store.update_incident(rec.id, alert_cleared=cleared)
            result.updated.append(rec.id)
            del updated
            continue
        if not firing:
            result.skipped.append(f"{inc.alertname}: resolved before it was ever seen firing")
            continue
        if inc.severity not in (Severity.PAGE, Severity.TICKET):
            result.skipped.append(f"{inc.alertname}: severity {inc.severity.value} does not open an incident")
            continue
        target = _attach_target(store, inc)
        annotations = {**hook.commonAnnotations, **alert.annotations}
        if target:
            store.add_alert(inc.fingerprint or "", target, alertname=inc.alertname, status=alert.status,
                            starts_at=alert.startsAt, ends_at=alert.endsAt, labels=inc.labels, annotations=annotations)
            store.add_timeline(target, "alert_attached", f"Alert {inc.alertname} ({inc.severity.value}) attached",
                               ts=alert.startsAt, data={"fingerprint": inc.fingerprint})
            _maybe_escalate(store, target, inc)
            if store.get_incident(target).alert_cleared:
                store.update_incident(target, alert_cleared=False)
            result.updated.append(target)
            continue
        inc = inc.model_copy(update={"id": _unique_id(store, inc.id)})
        store.create_incident(inc)
        store.add_alert(inc.fingerprint or "", inc.id, alertname=inc.alertname, status=alert.status,
                        starts_at=alert.startsAt, ends_at=alert.endsAt, labels=inc.labels, annotations=annotations)
        sev = inc.severity.value + (f" (label; burn rate says {inc.computed_severity.value})"
                                    if inc.severity_source == "label" and inc.computed_severity
                                    and inc.computed_severity is not inc.severity else "")
        store.add_timeline(inc.id, "alert_fired", f"Alert {inc.alertname} fired: {sev}", ts=alert.startsAt,
                           data={"fingerprint": inc.fingerprint, "burn_rate": inc.burn_rate})
        if inc.unmapped:
            store.update_incident(inc.id, triage_status="incomplete", triage_error=_unmapped_reason(inc, config))
            store.add_timeline(inc.id, "triage_incomplete", "Triage incomplete: " + _unmapped_reason(inc, config))
        store.audit("incident.create", "ok", actor="alertmanager", incident_id=inc.id, fingerprint=inc.fingerprint)
        result.created.append(inc)
    return result


def _unmapped_reason(inc: Incident, config: Config) -> str:
    tried = ", ".join(config.alert_mapping.service_labels + list(config.alert_mapping.label_map))
    return (f"no service: none of the labels ({tried}) mapped to a configured service. "
            "Add an alert_mapping.label_map entry, or set the service by hand.")


def _maybe_escalate(store: IncidentStore, incident_id_: str, inc: Incident) -> None:
    rec = store.get_incident(incident_id_)
    current = rec.incident
    if _ORDER[inc.severity] >= _ORDER[current.severity]:
        return
    if current.severity_source == "manual":
        store.add_timeline(rec.id, "note", f"Alert {inc.alertname} is {inc.severity.value}; severity was set by hand "
                           f"to {current.severity.value} and was not changed")
        return
    store.update_incident(rec.id, incident=current.model_copy(update={"severity": inc.severity}))
    store.add_timeline(rec.id, "severity_changed", f"Severity raised to {inc.severity.value} by alert {inc.alertname}")


def triage_incident(
    store: IncidentStore,
    incident_id_: str,
    metrics: MetricsSource,
    changes: ChangeStore,
    *,
    llm: LLMClient | None = None,
    cfg: TriageConfig | None = None,
    config: Config | None = None,
    actor: str | None = None,
    logs: LogsBackend | None = None,
    traces: TracesBackend | None = None,
    detection: list[CheckResult] | None = None,
    detection_error: str | None = None,
    scope: ScopeSource | None = None,
) -> EvidenceBundle | None:
    """Triage a saved incident and append a new immutable evidence bundle.

    Rule-outs and findings people added in Triage are read from the store and applied;
    similar earlier incidents are attached before the bundle is saved.

    Never raises for a triage failure: the incident is marked "Triage incomplete" with
    the reason, and a retry is a second call. The deterministic evidence is saved
    before the LLM is asked anything, so the LLM can never delay or block it.
    """
    rec = store.get_incident(incident_id_)
    inc = rec.incident
    config = config or Config()
    if inc.unmapped:
        reason = _unmapped_reason(inc, config)
        store.update_incident(rec.id, triage_status="incomplete", triage_error=reason)
        return None
    cfg = cfg or TriageConfig()
    try:
        svc = config.service(inc.service)
        ruled_out, findings = store.triage_state(rec.id)
        bundle = triage(inc, metrics, changes, llm=None, cfg=cfg, logs=logs, traces=traces,
                        log_selector_template=svc.log_selector if svc else None,
                        trace_service=svc.trace_service if svc else None,
                        slow_ms=(svc.latency_threshold_seconds if svc else 0.5) * 1000,
                        detection=detection, detection_error=detection_error, config=config, scope=scope,
                        ruled_out=ruled_out, findings=findings)
    except Exception as exc:  # noqa: BLE001 - the incident must survive any triage failure
        bundle = failed_bundle(inc, cfg, f"triage failed: {type(exc).__name__}: {exc}")
    try:
        bundle.past_incidents = similar_incidents(store, rec.id, bundle)
    except Exception as exc:  # noqa: BLE001 - past incidents are context; their failure must not lose the evidence
        bundle.past_incidents = []
        if bundle.verdict_detail:
            bundle.verdict_detail.not_checked.append(f"past incidents: lookup failed ({type(exc).__name__}: {exc})")
    saved = store.save_evidence(bundle)
    if bundle.triage_error:
        store.update_incident(rec.id, triage_status="incomplete", triage_error=bundle.triage_error)
        store.add_timeline(rec.id, "triage_incomplete", f"Triage incomplete: {bundle.triage_error}. Retry from Triage.")
        store.audit("triage.run", "incomplete", actor=actor, incident_id=rec.id, error=bundle.triage_error)
    else:
        store.update_incident(rec.id, triage_status="complete", triage_error=None)
        likely = f" ({bundle.likely_change_id})" if bundle.likely_change_id else ""
        store.add_timeline(rec.id, "triage_complete", f"Triage: {bundle.verdict_text}{likely}",
                           data={"evidence_id": saved.evidence_id})
        store.audit("triage.run", "ok", actor=actor, incident_id=rec.id, verdict=bundle.verdict,
                    evidence_id=saved.evidence_id)
    if llm is not None and not bundle.triage_error:
        explanation = llm.analyze(saved)
        store.save_explanation(saved.evidence_id or 0, explanation)
        saved = store.latest_evidence(rec.id) or saved
    return saved


def handle_webhook(
    payload: dict[str, Any],
    metrics: MetricsSource,
    changes: ChangeStore,
    store: IncidentStore,
    *,
    llm: LLMClient | None = None,
    cfg: TriageConfig | None = None,
    config: Config | None = None,
) -> list[EvidenceBundle]:
    """Stage 1 -> Stage 2: save the webhook, then triage each newly created incident."""
    result = ingest_webhook(payload, store, config=config)
    bundles: list[EvidenceBundle] = []
    for inc in actionable(result.created):
        bundle = triage_incident(store, inc.id, metrics, changes, llm=llm, cfg=cfg, config=config)
        if bundle is not None:
            bundles.append(bundle)
    return bundles
