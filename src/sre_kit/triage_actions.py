"""What a person can do in Triage: start it, rule out a suspect, add a finding, rerun.

Shared by the CLI and the Triage dashboard. Every input is appended (never edited),
written to the incident timeline and the audit log, and applied on the next run:

* a ruled-out change is never ranked again (a later "restore" undoes it);
* a finding is listed as that person's evidence for, against or context. It never
  changes a score or the verdict;
* a missing change is added to the change store as a manual change event, with no
  rollback command (commands are only ever derived by the kit, never typed in).

Text from people is kept as plain text, trimmed to a length and never run.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sre_kit.adapters.changes import ChangeStore
from sre_kit.config import Config
from sre_kit.incidents import ActionError, create_manual
from sre_kit.stages.s1_detect import SAFE_NAME
from sre_kit.models import ChangeEvent, ChangeKind
from sre_kit.store import IncidentRecord, IncidentStore

MAX_TEXT = 1000
STANCES = ("supports", "contradicts", "context")


def _text(value: str, what: str, limit: int = MAX_TEXT) -> str:
    text = " ".join(str(value).split())[:limit]
    if not text:
        raise ActionError(f"give a {what}")
    return text


def _known_change(store: IncidentStore, rec: IncidentRecord, change_id: str) -> None:
    bundle = store.latest_evidence(rec.id)
    ids = set()
    if bundle:
        ids = ({c.change.id for c in bundle.candidates} | {c.id for c in bundle.later_changes}
               | {r.change_id for r in bundle.ruled_out})
    if change_id not in ids:
        raise ActionError(f"{change_id!r} is not a change in this incident's latest triage")


def rule_out(store: IncidentStore, incident_id: str, change_id: str, reason: str, *, actor: str) -> None:
    """Rule out a suspect change: it stays visible but is never ranked again for this incident."""
    rec = store.get_incident(incident_id)
    change_id = change_id.strip()
    _known_change(store, rec, change_id)
    ruled, _ = store.triage_state(rec.id)
    if any(r.change_id == change_id for r in ruled):
        raise ActionError(f"{change_id} is already ruled out")
    reason = _text(reason, "reason for ruling it out")
    store.add_triage_input(rec.id, "rule_out", change_id=change_id, text=reason, author=actor)
    store.add_timeline(rec.id, "triage_input", f"{actor} ruled out {change_id}: {reason}", author=actor,
                       data={"change_id": change_id})
    store.audit("triage.rule_out", "ok", actor=actor, incident_id=rec.id, change_id=change_id)


def restore(store: IncidentStore, incident_id: str, change_id: str, *, actor: str) -> None:
    """Undo a rule-out (appended; the rule-out stays in the history)."""
    rec = store.get_incident(incident_id)
    ruled, _ = store.triage_state(rec.id)
    if not any(r.change_id == change_id for r in ruled):
        raise ActionError(f"{change_id} is not ruled out")
    store.add_triage_input(rec.id, "restore", change_id=change_id, text="restored", author=actor)
    store.add_timeline(rec.id, "triage_input", f"{actor} put {change_id} back among the suspects", author=actor,
                       data={"change_id": change_id})
    store.audit("triage.restore", "ok", actor=actor, incident_id=rec.id, change_id=change_id)


def add_finding(store: IncidentStore, incident_id: str, text: str, *, actor: str, stance: str = "context",
                change_id: str | None = None) -> None:
    """Add something a person found. It is shown as theirs and never changes the ranking."""
    rec = store.get_incident(incident_id)
    if stance not in STANCES:
        raise ActionError(f"stance must be one of {', '.join(STANCES)}")
    text = _text(text, "finding")
    if change_id:
        change_id = change_id.strip()
        _known_change(store, rec, change_id)
    store.add_triage_input(rec.id, "finding", change_id=change_id or None, stance=stance, text=text, author=actor)
    about = f" about {change_id}" if change_id else ""
    store.add_timeline(rec.id, "triage_input", f"Finding by {actor}{about} ({stance}): {text}", author=actor,
                       data={"stance": stance, "change_id": change_id})
    store.audit("triage.finding", "ok", actor=actor, incident_id=rec.id, stance=stance, change_id=change_id)


def add_missing_change(store: IncidentStore, changes: ChangeStore, incident_id: str, *, actor: str, kind: str,
                       service: str, at: datetime, summary: str) -> ChangeEvent:
    """Record a change the kit didn't see (no rollback command: it is never typed in)."""
    rec = store.get_incident(incident_id)
    try:
        kind_ = ChangeKind(kind)
    except ValueError:
        raise ActionError(f"kind must be one of {', '.join(k.value for k in ChangeKind)}") from None
    service = service.strip()
    if not SAFE_NAME.match(service):
        raise ActionError("service names use letters, digits, '.', '_' and '-' (up to 63 characters)")
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    event = ChangeEvent(id=f"manual-{uuid.uuid4().hex[:10]}", timestamp=at, source="manual", service=service,
                        kind=kind_, diff_summary=_text(summary, "short description of the change", 300),
                        metadata={"added_by": actor, "incident": rec.id})
    changes.add([event])
    store.add_timeline(rec.id, "triage_input", f"{actor} added a missing change {event.id} ({kind_.value} on "
                       f"{service} at {at:%H:%M}Z): {event.diff_summary}", author=actor, data={"change_id": event.id})
    store.audit("triage.add_change", "ok", actor=actor, incident_id=rec.id, change_id=event.id, kind=kind_.value)
    return event


def start_from_service(store: IncidentStore, config: Config, *, service: str, at: datetime, actor: str,
                       severity: str = "ticket", title: str | None = None) -> IncidentRecord:
    """Open an incident for triage from just a service and a time (no alert)."""
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    return create_manual(store, config, service=service, severity=severity, actor=actor, at=at,
                         title=title or f"Triage of {service.strip()} from {at:%Y-%m-%d %H:%M}Z")


def parse_time(value: str) -> datetime:
    """An ISO 8601 time (``2026-11-17T14:05Z`` or with an offset); naive times are UTC."""
    text = value.strip().replace("Z", "+00:00").replace("z", "+00:00")
    try:
        at = datetime.fromisoformat(text)
    except ValueError:
        raise ActionError(f"not a time: {value!r} (use ISO 8601, e.g. 2026-11-17T14:05Z)") from None
    return at if at.tzinfo else at.replace(tzinfo=timezone.utc)
