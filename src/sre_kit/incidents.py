"""Incident actions a person takes from any tool: create, acknowledge, change severity, resolve.

Every action writes a timeline entry and an audit record. Nothing here closes an incident
on its own: :func:`resolve` is only ever called for a person.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime

from sre_kit.config import Config
from sre_kit.demo import demo_alert
from sre_kit.models import Incident, Severity, utcnow
from sre_kit.stages.s1_detect import SAFE_NAME, actionable, incident_id, ingest_webhook, parse_webhook
from sre_kit.store import IncidentRecord, IncidentStore

#: names a person may type as the actor of an action
ACTOR = re.compile(r"^[\w .@'-]{1,64}$")


class ActionError(ValueError):
    """The action is not allowed in the incident's current state, or its input is invalid."""


def actor_name(raw: str | None, default: str) -> str:
    """A safe actor label (falls back to ``default`` for empty or odd input)."""
    raw = (raw or "").strip()
    return raw if ACTOR.match(raw) else default


def _unique(store: IncidentStore, base: str) -> str:
    candidate, n = base, 2
    while store.find_incident(candidate) is not None:
        candidate, n = f"{base}-{n}", n + 1
    return candidate


def create_manual(store: IncidentStore, config: Config, *, service: str, severity: str, title: str,
                  actor: str, namespace: str | None = None, at: datetime | None = None) -> IncidentRecord:
    """Open an incident by hand (for something no alert caught)."""
    service = service.strip()
    if not SAFE_NAME.match(service):
        raise ActionError("service names use letters, digits, '.', '_' and '-' (up to 63 characters)")
    try:
        sev = Severity(severity)
    except ValueError:
        raise ActionError(f"severity must be one of {[s.value for s in Severity]}") from None
    title = " ".join(title.split())[:200]
    if not title:
        raise ActionError("give the incident a short title")
    now = at or utcnow()
    svc = config.services.get(service)
    inc = Incident(id=_unique(store, incident_id(service, now)), service=service,
                   namespace=namespace or (svc.namespace if svc else "default"), alertname="Manual", severity=sev,
                   severity_source="manual", started_at=now, summary=title, source="manual",
                   fingerprint=f"manual:{uuid.uuid4().hex[:12]}")
    rec = store.create_incident(inc, triage_status="pending", at=now)
    store.add_timeline(rec.id, "created", f"Opened by hand: {title}", author=actor, ts=now)
    store.audit("incident_create", "ok", actor=actor, incident_id=rec.id,
                **{"service": service, "severity": sev.value, "known_service": svc is not None})
    return rec


def acknowledge(store: IncidentStore, incident_id_: str, *, actor: str) -> IncidentRecord:
    rec = store.get_incident(incident_id_)
    if rec.status == "resolved":
        raise ActionError("this incident is resolved; reopen it first")
    if rec.status == "acknowledged":
        return rec
    rec = store.update_incident(rec.id, status="acknowledged", acknowledged_at=utcnow(), acknowledged_by=actor)
    store.add_timeline(rec.id, "acknowledged", f"Acknowledged by {actor}", author=actor)
    store.audit("incident_ack", "ok", actor=actor, incident_id=rec.id)
    return rec


def set_severity(store: IncidentStore, incident_id_: str, severity: str, *, actor: str) -> IncidentRecord:
    rec = store.get_incident(incident_id_)
    try:
        sev = Severity(severity)
    except ValueError:
        raise ActionError(f"severity must be one of {[s.value for s in Severity]}") from None
    old = rec.incident.severity
    if sev is old:
        return rec
    inc = rec.incident.model_copy(update={"severity": sev, "severity_source": "manual"})
    rec = store.update_incident(rec.id, incident=inc)
    store.add_timeline(rec.id, "severity", f"Severity changed from {old.value} to {sev.value} by {actor}", author=actor)
    store.audit("incident_severity", "ok", actor=actor, incident_id=rec.id, **{"from": old.value, "to": sev.value})
    return rec


def resolve(store: IncidentStore, incident_id_: str, *, actor: str, note: str = "") -> IncidentRecord:
    """A person resolves the incident (never called automatically)."""
    rec = store.get_incident(incident_id_)
    if rec.status == "resolved":
        return rec
    note = " ".join(note.split())[:500]
    rec = store.update_incident(rec.id, status="resolved", resolved_at=utcnow(), resolved_by=actor)
    store.add_timeline(rec.id, "resolved", f"Resolved by {actor}" + (f": {note}" if note else ""), author=actor)
    store.audit("incident_resolve", "ok", actor=actor, incident_id=rec.id,
                **{"alert_cleared": rec.alert_cleared})
    return rec


def reopen(store: IncidentStore, incident_id_: str, *, actor: str) -> IncidentRecord:
    rec = store.get_incident(incident_id_)
    if rec.status != "resolved":
        return rec
    rec = store.update_incident(rec.id, status="open", resolved_at=None, resolved_by=None)
    store.add_timeline(rec.id, "reopened", f"Reopened by {actor}", author=actor)
    store.audit("incident_reopen", "ok", actor=actor, incident_id=rec.id)
    return rec


def add_note(store: IncidentStore, incident_id_: str, text: str, *, actor: str) -> None:
    store.get_incident(incident_id_)
    text = text.strip()[:2000]
    if not text:
        raise ActionError("the note is empty")
    store.add_timeline(incident_id_, "note", text, author=actor)


def trigger_demo_incident(store: IncidentStore, config: Config) -> IncidentRecord:
    """Demo only: send the demo checkout alert through the normal webhook path as a new alert."""
    payload = demo_alert()
    tag = uuid.uuid4().hex[:8]
    for alert in payload["alerts"]:
        alert["fingerprint"] = f"demo-{tag}"
    result = ingest_webhook(payload, store, config=config)
    new = actionable(result.created)
    if new:
        return store.get_incident(new[0].id)
    [inc] = actionable(parse_webhook(payload, config=config))
    open_ = store.open_incident_for(inc.service)
    if open_ is None:  # pragma: no cover - ingest always creates or attaches
        raise ActionError("the demo alert did not create an incident")
    return open_


def incident_view(rec: IncidentRecord) -> dict:
    """JSON-safe summary of an incident for dashboards (text is escaped by the page, never trusted)."""
    inc = rec.incident
    return {
        "id": rec.id, "service": inc.service, "namespace": inc.namespace, "severity": inc.severity.value,
        "severity_source": inc.severity_source, "computed_severity": inc.computed_severity.value if inc.computed_severity else None,
        "status": rec.status, "triage_status": rec.triage_status, "triage_error": rec.triage_error,
        "alert_cleared": rec.alert_cleared, "alertname": inc.alertname, "summary": inc.summary or "",
        "source": inc.source, "unmapped": inc.unmapped, "started_at": inc.started_at.isoformat(),
        "created_at": rec.created_at.isoformat(), "updated_at": rec.updated_at.isoformat(),
        "acknowledged_at": rec.acknowledged_at.isoformat() if rec.acknowledged_at else None,
        "acknowledged_by": rec.acknowledged_by, "resolved_at": rec.resolved_at.isoformat() if rec.resolved_at else None,
        "resolved_by": rec.resolved_by, "burn_rate": inc.burn_rate,
    }
