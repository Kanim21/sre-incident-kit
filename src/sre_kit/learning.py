"""Learning: what happened, and what will we change?

Everything the Learning tool shows is computed here from the shared store, in Python:

* the merged timeline: recorded entries (alerts, notes, acknowledgments, hand-offs) plus
  changes, onset, mitigation runs and recovery checks taken from the evidence; people can
  add, correct and hide entries, and every edit is kept;
* impact: measured duration, failed requests and error budget, plus the customer impact
  a person describes;
* contributing factors, each with its evidence. The text says "likely contributing
  change", never "root cause"; only a person may write that;
* what went well and what didn't: suggested from evidence, then edited by a person;
* action items: suggestions that name this incident's change, signals and steps, then
  owner, due date and status; GitHub issue drafts are text to copy;
* ADR drafts, numbered after your ADR folder and every earlier draft;
* the document: generated or edited versions, never overwritten, with a review state;
* trends across incidents, which say so when there are too few to conclude anything.

Anything the data does not support says "Needs your input". A postmortem can also be
written by hand, with no incident (``manual-<n>``). Nothing here sends anything or
writes outside the database.
"""

from __future__ import annotations

import re
import statistics
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

from sre_kit.models import ChangeKind, EvidenceBundle, FailureClass, utcnow
from sre_kit.stages.s4_learn import ACTIONS, budget_from_measurements, next_adr_number, recovered_at, slugify
from sre_kit.store import VersionConflict, parse_ts

NEEDS = "Needs your input"
MAX_TEXT = 4000
MAX_DOC = 200_000
REVIEW_STATES = ("draft", "in review", "approved")
ACTION_STATUSES = ("open", "in progress", "done")
INPUT_FIELDS = ("impact", "started_at", "ended_at", "factors_extra", "factors_hidden", "well", "didnt")
_ROOT_CAUSE = re.compile(r"root[\s-]*cause", re.I)
_DONE_RUNS = ("done", "simulated", "manual")


class LearningError(ValueError):
    """A request the Learning tool refuses (shown to the person as is)."""


@dataclass
class Doc:
    """What one postmortem is about: an incident, or a postmortem written by hand."""

    key: str
    incident_id: str | None
    title: str
    service: str | None
    manual: bool
    status: str | None = None
    created_at: datetime | None = None


def resolve(rt, key: str) -> Doc:  # noqa: ANN001
    """The doc for an incident id or a ``manual-<n>`` key. Raises KeyError if neither exists."""
    if key.startswith("manual-"):
        m = rt.store.manual_doc(key)
        if m is None:
            raise KeyError(key)
        return Doc(key=key, incident_id=None, title=m["title"], service=m["service"], manual=True,
                   created_at=m["created_at"])
    rec = rt.store.get_incident(key)
    return Doc(key=rec.id, incident_id=rec.id, title=f"{rec.incident.service}: {rec.incident.alertname}",
               service=rec.incident.service, manual=False, status=rec.status, created_at=rec.created_at)


def create_manual(rt, title: str, *, service: str | None, actor: str) -> str:  # noqa: ANN001
    title = _clean(title, 200)
    if not title:
        raise LearningError("give the postmortem a title")
    svc = _clean(service or "", 63) or None
    key = rt.store.add_manual_doc(title, service=svc, author=actor)
    rt.store.audit("learning.manual", "ok", actor=actor, doc=key, title=title)
    return key


# --- small helpers ---------------------------------------------------------------------------------

def _clean(text: str, limit: int = MAX_TEXT) -> str:
    """Trim, drop control characters (except newlines and tabs) and cap the length."""
    text = "".join(ch for ch in str(text) if ch in "\n\t" or ch >= " ")
    return text.strip()[:limit]


def _iso(ts: datetime | None) -> str | None:
    return ts.isoformat() if ts else None


def _t(ts: datetime | None) -> str:
    return ts.strftime("%Y-%m-%d %H:%M UTC") if ts else NEEDS


def _mins(a: datetime | None, b: datetime | None) -> float | None:
    return (b - a).total_seconds() / 60 if a and b else None


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _parse_time(value: str) -> datetime:
    try:
        ts = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        raise LearningError(f"not a date and time: {value!r} (use 2026-11-17T14:05Z)") from None
    if ts.tzinfo is None:
        raise LearningError("give a time zone, for example 2026-11-17T14:05Z")
    return ts


def _evidence(rt, doc: Doc) -> EvidenceBundle | None:  # noqa: ANN001
    return rt.store.latest_evidence(doc.incident_id) if doc.incident_id else None


def _onset(bundle: EvidenceBundle | None) -> datetime | None:
    """Measured onset only: an onset assumed from the alert time is not data."""
    if bundle is None:
        return None
    if bundle.measurements.onset_at:
        return bundle.measurements.onset_at
    if bundle.onset and bundle.onset.method == "data":
        return bundle.onset.at
    return None


def _recovered(bundle: EvidenceBundle | None, watches: list[dict[str, Any]]) -> datetime | None:
    seen = [w["checked_at"] for w in watches if w["state"] == "Recovered" and w["checked_at"]]
    if bundle is not None and (r := recovered_at(bundle)):
        seen.append(r)
    return min(seen) if seen else None


@dataclass
class Facts:
    """Everything one postmortem draws on, read once per request."""

    doc: Doc
    bundle: EvidenceBundle | None
    rec: Any
    runs: list[dict[str, Any]]
    watches: list[dict[str, Any]]
    inputs: dict[str, dict[str, Any]]
    actions: list[dict[str, Any]]
    adrs: list[dict[str, Any]]

    def value(self, field: str, default: Any = None) -> Any:
        return self.inputs.get(field, {}).get("value", default)


def facts(rt, doc: Doc) -> Facts:  # noqa: ANN001
    iid = doc.incident_id
    return Facts(doc=doc, bundle=_evidence(rt, doc), rec=rt.store.get_incident(iid) if iid else None,
                 runs=list(reversed(rt.store.runs(iid))) if iid else [],
                 watches=list(reversed(rt.store.watches(iid))) if iid else [],
                 inputs=rt.store.inputs(doc.key), actions=rt.store.action_items(doc.key),
                 adrs=rt.store.adr_drafts(doc.key))


# --- timeline ---------------------------------------------------------------------------------------

def _derived(rt, f: Facts, stored_kinds: set[str]) -> list[dict[str, Any]]:  # noqa: ANN001
    """Entries taken from the evidence and the mitigation records (not stored as timeline rows)."""
    out: list[dict[str, Any]] = []

    def add(key: str, ts: datetime | None, kind: str, text: str, source: str) -> None:
        if ts is not None:
            out.append({"key": key, "ts": ts, "kind": kind, "text": text, "source": source, "author": None})

    b = f.bundle
    if b is not None:
        likely = b.likely_change_id
        shown = {c.change.id for c in b.candidates if c.rank <= 3} | ({likely} if likely else set())
        for c in b.candidates:
            if c.change.id in shown:
                tag = " (likely contributing change)" if c.change.id == likely else ""
                add(f"change:{c.change.id}", c.change.timestamp, "change",
                    f"Change {c.change.id}{tag}: {c.change.kind.value} on {c.change.service} from {c.change.source}: "
                    f"{c.change.diff_summary}", "triage evidence")
        for ch in b.later_changes:
            add(f"change:{ch.id}", ch.timestamp, "change",
                f"Change {ch.id} made after symptoms began ({ch.kind.value} on {ch.service}): {ch.diff_summary}",
                "triage evidence")
        onset = _onset(b)
        if onset:
            add("onset", onset, "onset", "Symptoms began (first sample over threshold)", "measured")
        if "triage_complete" not in stored_kinds:  # triage usually records its own entry
            add(f"triage:{b.evidence_id}", b.generated_at, "triage", f"Triage: {b.verdict_text}", "triage evidence")
    for r in f.runs:
        what = r["command"] or r["option_id"]
        add(f"run:{r['id']}", r["started_at"], "action", f"Mitigation started: {what}", "mitigation")
        if r["finished_at"]:
            end = {"done": "finished", "failed": f"failed (exit code {r['exit_code']})", "simulated": "simulated (demo)",
                   "manual": "recorded as done by hand"}.get(r["state"], r["state"])
            add(f"run-end:{r['id']}", r["finished_at"], "action", f"Mitigation {end}: {what}", "mitigation")
    for w in f.watches:
        if w["state"] != "watching":
            add(f"watch:{w['id']}", w["checked_at"] or w["until_at"], "recovery",
                f"Recovery check: {w['state']}. {w['detail'] or ''}".strip(), "recovery watch")
    return out


def timeline(rt, f: Facts) -> list[dict[str, Any]]:  # noqa: ANN001
    """Every entry, oldest first, with ``hidden`` and ``corrected`` applied (hidden ones included)."""
    stored = rt.store.timeline(f.doc.incident_id or f.doc.key)
    entries = [{"key": f"t:{e.id}", "ts": e.ts, "kind": e.kind, "text": e.text, "source": "recorded",
                "author": e.author, "hidden": e.hidden, "corrected": e.corrected} for e in stored]
    has_alert = any(e.kind.startswith("alert_") for e in stored)
    derived = _derived(rt, f, {e.kind for e in stored})
    if f.rec is not None and not has_alert:
        inc = f.rec.incident
        derived.append({"key": "alert", "ts": inc.started_at, "kind": "alert", "source": "incident",
                        "text": f"Alert {inc.alertname} fired ({inc.severity.value})", "author": None})
    entries += [d | {"hidden": False, "corrected": None} for d in derived]
    edits = rt.store.timeline_edits(f.doc.key)
    for e in entries:
        ed = edits.get(e["key"])
        if ed:
            if ed["hidden"] is not None:
                e["hidden"] = ed["hidden"]
            if ed["corrected"] is not None:  # "" means the person removed their correction
                e["corrected"] = ed["corrected"] or None
            e["edited_by"], e["edited_at"] = ed["author"], ed["at"]
        e["display"] = e["corrected"] or e["text"]
    entries.sort(key=lambda e: (e["ts"], e["key"]))
    return entries


def add_entry(rt, doc: Doc, *, at: str, text: str, actor: str) -> int:  # noqa: ANN001
    text = _clean(text)
    if not text:
        raise LearningError("write what happened")
    ts = _parse_time(at)
    eid = rt.store.add_timeline(doc.incident_id or doc.key, "postmortem_note", text, ts=ts, author=actor)
    rt.store.audit("learning.timeline_add", "ok", actor=actor, incident_id=doc.incident_id, doc=doc.key, entry=eid)
    return eid


def edit_entry(rt, f: Facts, *, key: str, hidden: bool | None, corrected: str | None, actor: str) -> None:  # noqa: ANN001
    if not any(e["key"] == key for e in timeline(rt, f)):
        raise LearningError("unknown timeline entry")
    if hidden is None and corrected is None:
        raise LearningError("nothing to change")
    fixed = None if corrected is None else _clean(corrected)
    rt.store.add_timeline_edit(f.doc.key, key, hidden=hidden, corrected=fixed, author=actor)
    rt.store.audit("learning.timeline_edit", "ok", actor=actor, incident_id=f.doc.incident_id, doc=f.doc.key,
                   entry=key, hidden=hidden, corrected=fixed)


# --- impact -----------------------------------------------------------------------------------------

def _slo_target(rt, f: Facts) -> float:  # noqa: ANN001
    svc = rt.config.service(f.doc.service) if f.doc.service else None
    return svc.slo_target if svc else 0.999


def impact(rt, f: Facts) -> dict[str, Any]:  # noqa: ANN001
    """Measured values, or what a person entered (labeled), or "Needs your input"."""
    m = f.bundle.measurements if f.bundle else None
    start, start_src = _onset(f.bundle), "measured"
    if start is None and f.value("started_at"):
        start, start_src = parse_ts(f.value("started_at")), "entered by you"
    end, end_src = _recovered(f.bundle, f.watches), "measured"
    if end is None and f.value("ended_at"):
        end, end_src = parse_ts(f.value("ended_at")), "entered by you"
    duration = _mins(start, end)
    budget = budget_from_measurements(f.bundle, _slo_target(rt, f)) if f.bundle else None
    failed = m.failed_requests if m and m.failed_requests is not None else None
    missing = []
    if start is None:
        missing.append("start (the onset wasn't measured)")
    if end is None:
        missing.append("end (recovery wasn't measured)")
    if failed is None:
        missing.append("failed requests (not measured)")
    if budget is None:
        missing.append("error budget (no measured error count)")
    if not f.value("impact"):
        missing.append("customer impact (only you can describe it)")
    return {
        "started_at": _iso(start), "started_source": start_src if start else None,
        "ended_at": _iso(end), "ended_source": end_src if end else None,
        "duration_minutes": round(duration, 1) if duration is not None else None,
        "duration_source": ("measured" if start_src == end_src == "measured" else "uses times entered by you")
        if duration is not None else None,
        "failed_requests": failed, "total_requests": m.total_requests if m else None,
        "error_ratio": m.error_ratio if m else None, "window_minutes": m.window_minutes if m else None,
        "budget_percent": round(budget, 3) if budget is not None else None, "slo_target": _slo_target(rt, f),
        "customer_impact": f.value("impact"), "missing": missing,
    }


# --- contributing factors ---------------------------------------------------------------------------

def _link(tool: str, tile: str, text: str) -> dict[str, str]:
    return {"tool": tool, "tile": tile, "text": text}


def generated_factors(f: Facts) -> list[dict[str, Any]]:
    """Factors the evidence supports, each with its evidence. Never says "root cause"."""
    b, out = f.bundle, []
    if b is None:
        return out
    likely = b.likely
    if likely:
        ch = likely.change
        out.append({"id": f"change:{ch.id}", "text": f"Likely contributing change {ch.id}: {ch.kind.value} on "
                    f"{ch.service} ({ch.diff_summary}), {likely.minutes_before_alert:.0f} min before the alert",
                    "evidence": [_link("triage", "changes", f"ranked first, score {likely.score:.2f}: "
                                       + "; ".join(likely.reasons[:3])),
                                 _link("triage", "verdict", b.verdict_text)]})
        if likely.minutes_before_alert > 5:
            out.append({"id": "detection_lag", "text": f"The alert fired {likely.minutes_before_alert:.0f} min "
                        f"after {ch.id}: nothing checked the change itself",
                        "evidence": [_link("triage", "onset", f"change at {_t(ch.timestamp)}, alert at "
                                           f"{_t(b.incident.started_at)}")]})
    unknown = [s for s in b.signals if s.state == "unknown"]
    if unknown:
        names = ", ".join(s.name for s in unknown[:6])
        out.append({"id": "unknown_signals", "text": f"{len(unknown)} signal(s) were Unknown during the incident "
                    f"({names}), so part of the picture was missing",
                    "evidence": [_link("triage", "symptom", "; ".join(f"{s.name}: {s.detail}" for s in unknown[:3]))]})
    if b.dependencies and b.dependencies.conclusion == "elsewhere":
        out.append({"id": "dependency", "text": f"The fault may start in a dependency: {b.dependencies.detail}",
                    "evidence": [_link("triage", "dependencies", b.dependencies.detail)]})
    if b.capacity and b.capacity.verdict in ("surge", "surge_and_fault"):
        out.append({"id": "surge", "text": f"Traffic surge: {b.capacity.detail}",
                    "evidence": [_link("triage", "load", b.capacity.detail)]})
    failed = [r for r in f.runs if r["state"] == "failed"]
    if failed:
        out.append({"id": "mitigation_failed", "text": f"{len(failed)} mitigation attempt(s) failed, which delayed "
                    "recovery", "evidence": [_link("mitigation", "execution", f"{r['command'] or r['option_id']}: exit "
                                                   f"code {r['exit_code']}") for r in failed[:3]]})
    stuck = [w for w in f.watches if w["state"] == "Not recovered"]
    if stuck:
        out.append({"id": "not_recovered", "text": f"{len(stuck)} mitigation(s) did not bring the signal back",
                    "evidence": [_link("mitigation", "recovery", f"{w['option_id']}: {w['detail']}") for w in stuck[:3]]})
    return out


def factors(f: Facts) -> dict[str, Any]:
    hidden = set(f.value("factors_hidden", []) or [])
    items = [x | {"hidden": x["id"] in hidden, "by": "evidence"} for x in generated_factors(f)]
    items += [{"id": f"yours:{i}", "text": t, "evidence": [], "hidden": False, "by": "you"}
              for i, t in enumerate(f.value("factors_extra", []) or [])]
    visible = [x for x in items if not x["hidden"]]
    return {"items": items, "visible": len(visible), "needs_more": len(visible) < 2,
            "likely_change_id": f.bundle.likely_change_id if f.bundle else None}


# --- what went well and what didn't -----------------------------------------------------------------

def suggested_well(f: Facts) -> tuple[list[str], list[str]]:
    """Suggestions from the evidence (a person edits them; they are never final on their own)."""
    well, didnt = [], []
    b, rec = f.bundle, f.rec
    if b is None:
        return well, didnt
    inc = b.incident
    well.append(f"The {inc.alertname} alert fired as {inc.severity.value} at {_t(inc.started_at)}.")
    fired = [s for s in b.signals if s.fired]
    if fired:
        well.append("The checks isolated the failing signal: " + ", ".join(s.name for s in fired[:4]) + ".")
    else:
        didnt.append("No check fired: current signals don't cover this failure.")
    unknown = [s for s in b.signals if s.state == "unknown"]
    if unknown:
        didnt.append(f"{len(unknown)} signal(s) were Unknown, so responders worked with part of the picture.")
    if b.likely:
        well.append(f"Triage ranked {b.likely.change.id} as the likely contributing change "
                    f"(score {b.likely.score:.2f}).")
        if b.likely.minutes_before_alert > 5:
            didnt.append(f"The alert came {b.likely.minutes_before_alert:.0f} min after the change.")
    else:
        didnt.append(f"Triage: {b.verdict_text}.")
    if rec is not None and rec.acknowledged_at:
        lag = _mins(rec.created_at, rec.acknowledged_at) or 0
        (well if lag <= 15 else didnt).append(f"Acknowledged {lag:.0f} min after the incident opened.")
    elif rec is not None:
        didnt.append("Nobody acknowledged the incident in the tool.")
    if any(w["state"] == "Recovered" for w in f.watches):
        well.append("Recovery was measured on the original signal after the mitigation.")
    elif f.runs and not f.watches:
        didnt.append("Recovery after the mitigation wasn't measured.")
    if any(r["state"] == "failed" for r in f.runs):
        didnt.append("A mitigation command failed.")
    if any(w["state"] == "Not recovered" for w in f.watches):
        didnt.append("A mitigation didn't bring the signal back.")
    if not f.runs:
        didnt.append("No mitigation is recorded for this incident.")
    return well, didnt


def went_well(f: Facts) -> dict[str, Any]:
    sw, sd = suggested_well(f)
    return {"suggested_well": sw, "suggested_didnt": sd,
            "well": f.value("well"), "didnt": f.value("didnt"),
            "edited": "well" in f.inputs or "didnt" in f.inputs,
            "edited_by": (f.inputs.get("well") or f.inputs.get("didnt") or {}).get("author")}


# --- action items ---------------------------------------------------------------------------------

_KIND_ACTION = {
    ChangeKind.SECRET: "Rotate {svc} secrets with an overlap window and an auth probe that blocks the rotation on {sig}",
    ChangeKind.IAM: "Test IAM and RBAC changes for {svc} against a synthetic call before they apply",
    ChangeKind.DEPLOY: "Gate {svc} deploys on {sig} with automated canary analysis",
    ChangeKind.CONFIG: "Validate {svc} config changes like this one in CI before rollout",
    ChangeKind.INGRESS: "Check ingress and timeout changes for {svc} against upstream latency in CI",
    ChangeKind.TERRAFORM: "Add a plan review rule for infrastructure changes like this one on {svc}",
    ChangeKind.FEATURE_FLAG: "Roll out flag changes on {svc} gradually, with {sig} as the guard",
}


def suggest_actions(f: Facts) -> list[dict[str, Any]]:
    """Suggestions that name this incident's change, signals and steps, not just its failure type."""
    b, out = f.bundle, []
    iid = f.doc.incident_id or f.doc.key
    added = {a["check_rule"] for a in f.actions if a["check_rule"]}

    def add(key: str, title: str, why: str) -> None:
        out.append({"key": key, "title": title, "why": why, "added": key in added})

    if b is not None:
        svc = b.incident.service
        fired = [s.name for s in b.signals if s.fired]
        sig = fired[0] if fired else "the error-rate SLO"
        likely = b.likely
        if likely:
            ch = likely.change
            add(f"change:{ch.id}", _KIND_ACTION.get(ch.kind, "Review changes like {id} on {svc}").format(
                svc=svc, sig=sig, id=ch.id), f"{ch.id} ({ch.source}): {ch.diff_summary}")
            if likely.minutes_before_alert > 5:
                add("lag", f"Alert sooner on {sig} for {svc}",
                    f"It fired {likely.minutes_before_alert:.0f} min after {ch.id}")
        elif fired:
            add("markers", f"Record change markers for {svc} from Argo CD, Terraform and flags",
                f"No recorded change explains {', '.join(fired[:3])} in {iid}")
        for s in [s for s in b.signals if s.state == "unknown"][:3]:
            add(f"signal:{s.name}", f"Connect the {s.name} signal for {svc}", f"It was Unknown during {iid}: {s.detail}")
        if b.dependencies and b.dependencies.conclusion == "elsewhere":
            add("dependency", f"Alert on {svc}'s dependencies directly", b.dependencies.detail)
        if b.capacity and b.capacity.verdict in ("surge", "surge_and_fault"):
            add("surge", f"Review autoscaling and limits for {svc}", b.capacity.detail)
    for r in [r for r in f.runs if r["state"] == "failed"][:2]:
        add(f"run:{r['id']}", f"Fix the mitigation path {r['option_id']}",
            f"It failed with exit code {r['exit_code']} during {iid}")
    for w in [w for w in f.watches if w["state"] == "Not recovered"][:2]:
        add(f"watch:{w['id']}", f"Find out why {w['option_id']} didn't recover the service", w["detail"] or "")
    if f.rec is not None and f.rec.acknowledged_at and (_mins(f.rec.created_at, f.rec.acknowledged_at) or 0) > 15:
        add("ack", f"Check paging for {f.rec.incident.service}",
            f"Acknowledgment took {_mins(f.rec.created_at, f.rec.acknowledged_at):.0f} min")
    return out


def action_view(f: Facts, today: date | None = None) -> dict[str, Any]:
    today = today or utcnow().date()
    items = []
    for a in f.actions:
        due = date.fromisoformat(a["due"]) if a["due"] else None
        overdue = bool(due and due < today and a["status"] != "done")
        items.append(a | {"overdue": overdue, "no_owner": not a["owner"], "no_due": due is None})
    return {"items": items, "suggestions": suggest_actions(f),
            "overdue": sum(1 for a in items if a["overdue"]),
            "open": sum(1 for a in items if a["status"] != "done")}


def _due(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value.strip()).isoformat()
    except ValueError:
        raise LearningError(f"not a date: {value!r} (use 2026-12-31)") from None


def add_action(rt, f: Facts, *, title: str, owner: str, due: str, suggestion: str | None, actor: str) -> int:  # noqa: ANN001
    why = ""
    if suggestion:
        s = next((x for x in suggest_actions(f) if x["key"] == suggestion), None)
        if s is None:
            raise LearningError("that suggestion no longer applies")
        if s["added"]:
            raise LearningError("that suggestion is already an action item")
        title, why = title or s["title"], s["why"]
    title = _clean(title, 300)
    if not title:
        raise LearningError("write the action")
    item = rt.store.add_action_item(f.doc.key, title, owner=_clean(owner, 64) or None, due=_due(due),
                                    suggestion=suggestion, evidence={"why": why} if why else {})
    rt.store.audit("learning.action_add", "ok", actor=actor, incident_id=f.doc.incident_id, doc=f.doc.key, item=item,
                   title=title)
    return item


def update_action(rt, f: Facts, item_id: int, *, owner: str | None, due: str | None, status: str | None,  # noqa: ANN001
                  actor: str) -> None:
    if not any(a["id"] == item_id for a in f.actions):
        raise LearningError("unknown action item")
    if status is not None and status not in ACTION_STATUSES:
        raise LearningError("status must be open, in progress or done")
    fields = {"owner": None if owner is None else _clean(owner, 64), "due": None if due is None else (_due(due) or ""),
              "status": status}
    rt.store.update_action_item(item_id, **fields)
    rt.store.audit("learning.action_update", "ok", actor=actor, incident_id=f.doc.incident_id, doc=f.doc.key,
                   item=item_id, **{k: v for k, v in fields.items() if v is not None})


def issue_draft(f: Facts, item: dict[str, Any]) -> dict[str, str]:
    """Title and body for a GitHub issue: text to copy. The kit never creates the issue."""
    lines = [f"From the postmortem for {f.doc.key} ({f.doc.title}).", ""]
    if item["evidence"].get("why"):
        lines += [f"Why: {item['evidence']['why']}", ""]
    lines += [f"- Owner: {item['owner'] or NEEDS}", f"- Due: {item['due'] or NEEDS}", f"- Status: {item['status']}",
              "", "_Drafted by sre-incident-kit. Review before filing._"]
    return {"title": item["title"], "body": "\n".join(lines)}


# --- decisions (ADR drafts) ------------------------------------------------------------------------

def adr_floor(rt) -> tuple[int, str]:  # noqa: ANN001
    """Highest number already used in your ADR folder (read only) and where it came from."""
    folder = rt.config.learning.adr_dir
    if not folder:
        return 0, "learning.adr_dir isn't set, so only earlier drafts here are counted"
    path = Path(folder).expanduser()
    if not path.is_dir():
        return 0, f"{folder} isn't a folder here, so only earlier drafts are counted"
    return next_adr_number(path) - 1, f"after the ADRs in {folder}"


def adr_suggestion(f: Facts) -> dict[str, str]:
    b = f.bundle
    fc = b.likely.matched_class if b and b.likely and b.likely.matched_class else FailureClass.UNKNOWN
    title = ACTIONS[fc][1]
    if b and b.likely:
        ch = b.likely.change
        context = (f"{f.doc.key}: {b.incident.service} had a {fc.value} failure. Likely contributing change "
                   f"{ch.id} ({ch.kind.value}): {ch.diff_summary}.")
    elif b:
        context = f"{f.doc.key}: {b.incident.service}. {b.verdict_text}."
    else:
        context = f"{f.doc.key}: {f.doc.title}."
    return {"title": title, "context": context, "decision": "", "consequences": ""}


def adr_markdown(number: int, *, title: str, context: str, decision: str, consequences: str, doc: Doc) -> str:
    return "\n".join([
        f"# ADR-{number:04d}: {title}", "", "- Status: Proposed", f"- Date: {utcnow().date().isoformat()}",
        f"- Postmortem: {doc.key}", "", "## Context", "", context or f"**{NEEDS}**", "", "## Decision", "",
        decision or f"**{NEEDS}**", "", "## Consequences", "", consequences or f"**{NEEDS}**", ""])


def add_adr(rt, f: Facts, *, title: str, context: str, decision: str, consequences: str, actor: str) -> int:  # noqa: ANN001
    title = _clean(title, 200)
    if not title:
        raise LearningError("give the decision a title")
    floor, _ = adr_floor(rt)
    parts = {k: _clean(v) for k, v in {"context": context, "decision": decision, "consequences": consequences}.items()}
    number = rt.store.add_adr_draft(f.doc.key, title, lambda n: adr_markdown(n, title=title, doc=f.doc, **parts),
                                    floor=floor, author=actor)
    rt.store.audit("learning.adr", "ok", actor=actor, incident_id=f.doc.incident_id, doc=f.doc.key, number=number,
                   title=title)
    return number


def adr_filename(row: dict[str, Any]) -> str:
    return f"{row['number']:04d}-{slugify(row['title'])}.md"


# --- inputs ---------------------------------------------------------------------------------------

def set_input(rt, f: Facts, field: str, value: Any, *, actor: str) -> None:  # noqa: ANN001
    if field not in INPUT_FIELDS:
        raise LearningError(f"unknown field {field!r}")
    if field in ("impact",):
        value = _clean(value or "")
    elif field in ("started_at", "ended_at"):
        value = _parse_time(value).isoformat() if value else None
    elif field in ("factors_extra", "well", "didnt"):
        if not isinstance(value, list):
            raise LearningError(f"{field} must be a list")
        value = [t for t in (_clean(x, 1000) for x in value[:50]) if t]
    elif field == "factors_hidden":
        if not isinstance(value, list):
            raise LearningError("factors_hidden must be a list")
        known = {x["id"] for x in generated_factors(f)}
        value = [x for x in value if x in known]
    rt.store.add_input(f.doc.key, field, value, author=actor)
    rt.store.audit("learning.input", "ok", actor=actor, incident_id=f.doc.incident_id, doc=f.doc.key, field=field)


# --- the document ---------------------------------------------------------------------------------

def render(rt, f: Facts) -> str:  # noqa: ANN001
    """The postmortem as Markdown, from the tiles and what people wrote. Never says "root cause"
    unless a person wrote it."""
    imp, fac, ww = impact(rt, f), factors(f), went_well(f)
    b = f.bundle
    need = f"**{NEEDS}**"
    md = [f"# Postmortem: {f.doc.title}", "",
          f"_Drafted by sre-incident-kit on {_t(utcnow())} from recorded evidence"
          + (f" for {f.doc.incident_id}" if f.doc.incident_id else " (written by hand, no incident)")
          + ". Review every section before publishing._", ""]
    if b and b.likely:
        md += [f"**Summary:** {b.incident.service}: likely contributing change `{b.likely.change.id}`.", ""]
    elif b:
        md += [f"**Summary:** {b.incident.service}: {b.verdict_text.lower()}.", ""]
    else:
        md += [f"**Summary:** {need}", ""]
    md += ["## Timeline", "", "| Time | Event | Source |", "|---|---|---|"]
    rows = [e for e in timeline(rt, f) if not e["hidden"]]
    md += [f"| {_t(e['ts'])} | {_cell(e['display'])}{' (corrected)' if e['corrected'] else ''} | {e['source']} |"
           for e in rows] or [f"| | {need}: add what happened | |"]
    md += ["", "## Impact", ""]
    md.append(f"- **Started:** {_t(parse_ts(imp['started_at'])) + ' (' + imp['started_source'] + ')' if imp['started_at'] else need}")
    md.append(f"- **Recovered:** {_t(parse_ts(imp['ended_at'])) + ' (' + imp['ended_source'] + ')' if imp['ended_at'] else need}")
    md.append(f"- **Duration:** {str(round(imp['duration_minutes'])) + ' min (' + imp['duration_source'] + ')' if imp['duration_minutes'] is not None else need}")
    if imp["failed_requests"] is not None:
        md.append(f"- **Failed requests:** {imp['failed_requests']:.0f} of {imp['total_requests'] or 0:.0f} "
                  f"({(imp['error_ratio'] or 0) * 100:.1f}%) in the {imp['window_minutes'] or 0:.0f} min window (measured)")
    else:
        md.append(f"- **Failed requests:** {need} (not measured)")
    md.append(f"- **Error budget used:** {str(imp['budget_percent']) + '% of the 30-day budget at ' + format(imp['slo_target'] * 100, 'g') + '%' if imp['budget_percent'] is not None else need}")
    md.append(f"- **Customer impact:** {imp['customer_impact'] or need}")
    md += ["", "## Contributing factors", ""]
    for x in [x for x in fac["items"] if not x["hidden"]]:
        md.append(f"- {x['text']}" + (" _(written by you)_" if x["by"] == "you" else ""))
        md += [f"  - Evidence ({e['tool']}, {e['tile']}): {e['text']}" for e in x["evidence"]]
    if fac["needs_more"]:
        md.append(f"- {need}: the evidence supports fewer than two factors. Add the others.")
    md += ["", "## What went well", ""]
    md += [f"- {x}" for x in (ww["well"] if ww["well"] is not None else ww["suggested_well"])] or [f"- {need}"]
    md += ["", "## What didn't go well", ""]
    md += [f"- {x}" for x in (ww["didnt"] if ww["didnt"] is not None else ww["suggested_didnt"])] or [f"- {need}"]
    if not ww["edited"]:
        md += ["", "_These lists are suggestions from the evidence; nobody has reviewed them yet._"]
    md += ["", "## Action items", "", "| Action | Owner | Due | Status |", "|---|---|---|---|"]
    md += [f"| {_cell(a['title'])} | {_cell(a['owner'] or NEEDS)} | {a['due'] or NEEDS} | {a['status']} |"
           for a in f.actions] or [f"| {need}: add at least one action | | | |"]
    md += ["", "## Decisions", ""]
    md += [f"- ADR-{a['number']:04d}: {a['title']} (draft, `{adr_filename(a)}`)" for a in f.adrs] or ["- None recorded."]
    return "\n".join(md) + "\n"


def versions(rt, doc: Doc) -> list[dict[str, Any]]:  # noqa: ANN001
    return [{"version": v["version"], "kind": v["kind"], "review_state": v["review_state"], "author": v["author"],
             "created_at": v["created_at"], "length": len(v["markdown"])} for v in rt.store.postmortem_versions(doc.key)]


def generate(rt, f: Facts, *, actor: str, expect_version: int | None) -> int:  # noqa: ANN001
    """Save a freshly generated version. Earlier versions, edited ones included, are never changed."""
    try:
        v = rt.store.save_postmortem(f.doc.key, render(rt, f), title=f"Postmortem: {f.doc.title}",
                                     incident_id=f.doc.incident_id, kind="generated", author=actor,
                                     expect_version=expect_version)
    except VersionConflict as exc:
        raise LearningError(f"{exc}; reload before regenerating") from None
    rt.store.audit("learning.generate", "ok", actor=actor, incident_id=f.doc.incident_id, doc=f.doc.key, version=v)
    return v


def save_edit(rt, f: Facts, markdown: str, *, actor: str, expect_version: int) -> int:  # noqa: ANN001
    text = "".join(ch for ch in markdown if ch in "\n\t" or ch >= " ")[:MAX_DOC]
    if not text.strip():
        raise LearningError("the document is empty")
    try:
        v = rt.store.save_postmortem(f.doc.key, text, title=f"Postmortem: {f.doc.title}", incident_id=f.doc.incident_id,
                                     kind="edited", author=actor, expect_version=expect_version)
    except VersionConflict as exc:
        raise LearningError(f"{exc}; your text is still in the editor: copy it, reload and merge") from None
    rt.store.audit("learning.save", "ok", actor=actor, incident_id=f.doc.incident_id, doc=f.doc.key, version=v)
    return v


def set_review(rt, doc: Doc, version: int, state: str, *, actor: str) -> None:  # noqa: ANN001
    if state not in REVIEW_STATES:
        raise LearningError("review state must be draft, in review or approved")
    if not any(v["version"] == version for v in rt.store.postmortem_versions(doc.key)):
        raise LearningError("unknown version")
    rt.store.set_review_state(doc.key, version, state)
    rt.store.audit("learning.review", "ok", actor=actor, incident_id=doc.incident_id, doc=doc.key, version=version,
                   state=state)


def version_text(rt, doc: Doc, version: int | None) -> dict[str, Any]:  # noqa: ANN001
    rows = rt.store.postmortem_versions(doc.key)
    if not rows:
        raise LearningError("nothing saved yet")
    row = rows[-1] if version is None else next((r for r in rows if r["version"] == version), None)
    if row is None:
        raise LearningError("unknown version")
    return row


def says_root_cause(text: str) -> bool:
    return bool(_ROOT_CAUSE.search(text))


# --- trends ---------------------------------------------------------------------------------------

def trends(rt) -> dict[str, Any]:  # noqa: ANN001
    """Time to detect, acknowledge, mitigate and recover; repeat causes; open actions.

    detect: onset to alert; acknowledge: incident opened to acknowledged; mitigate: opened
    to the first mitigation that finished; recover: onset to measured recovery. Only
    measured times count."""
    store = rt.store
    incidents = store.list_incidents(limit=1000)
    samples: dict[str, list[float]] = {"detect": [], "acknowledge": [], "mitigate": [], "recover": []}
    causes: dict[tuple[str, str], list[str]] = {}
    classes: dict[str, list[str]] = {}
    for rec in incidents:
        b = store.latest_evidence(rec.id)
        onset = _onset(b)
        runs = store.runs(rec.id)
        watches = store.watches(rec.id)
        if onset and (d := _mins(onset, rec.incident.started_at)) is not None and d >= 0:
            samples["detect"].append(d)
        if rec.acknowledged_at and (d := _mins(rec.created_at, rec.acknowledged_at)) is not None:
            samples["acknowledge"].append(max(d, 0))
        done = [r["finished_at"] for r in runs if r["state"] in _DONE_RUNS and r["finished_at"]]
        if done and (d := _mins(rec.created_at, min(done))) is not None:
            samples["mitigate"].append(max(d, 0))
        rec_at = _recovered(b, watches)
        if onset and rec_at and (d := _mins(onset, rec_at)) is not None:
            samples["recover"].append(max(d, 0))
        if b is not None and b.likely:
            causes.setdefault((rec.incident.service, b.likely.change.kind.value), []).append(rec.id)
            if b.likely.matched_class:
                classes.setdefault(b.likely.matched_class.value, []).append(rec.id)
    n = len(incidents)
    minimum = rt.config.learning.min_trend_incidents
    metrics = {k: {"n": len(v), "median_minutes": round(statistics.median(v), 1) if v else None,
                   "max_minutes": round(max(v), 1) if v else None} for k, v in samples.items()}
    repeats = [{"service": s, "kind": k, "incidents": ids} for (s, k), ids in causes.items() if len(ids) > 1]
    repeats += [{"service": None, "kind": c, "incidents": ids} for c, ids in classes.items() if len(ids) > 1]
    items = store.action_items()
    today = utcnow().date()
    overdue = [a for a in items if a["due"] and a["status"] != "done" and date.fromisoformat(a["due"]) < today]
    return {"incidents": n, "minimum": minimum, "enough": n >= minimum, "metrics": metrics, "repeats": repeats,
            "open_actions": sum(1 for a in items if a["status"] != "done"), "overdue_actions": len(overdue),
            "conclusion": None if n >= minimum else
            f"Too few incidents to draw a conclusion: {n} recorded, {minimum} needed. The numbers are shown, "
            "but don't read a trend into them."}



# --- search ---------------------------------------------------------------------------------------

def search(rt, query: str, *, limit: int = 50) -> list[dict[str, Any]]:  # noqa: ANN001
    """Every saved postmortem (latest version) whose text or title contains ``query``."""
    q = _clean(query, 200).lower()
    if len(q) < 2:
        raise LearningError("search for at least two characters")
    out = []
    for p in rt.store.postmortems():
        text = p["markdown"]
        low = text.lower()
        i = low.find(q)
        if i < 0 and q not in p["title"].lower():
            continue
        start = max(0, i - 80) if i >= 0 else 0
        snippet = text[start: start + 240].replace("\n", " ")
        out.append({"doc": p["doc_key"], "title": p["title"], "version": p["version"], "kind": p["kind"],
                    "review_state": p["review_state"], "created_at": p["created_at"],
                    "snippet": ("…" if start else "") + snippet, "matches": low.count(q)})
        if len(out) >= limit:
            break
    return out


def docs(rt) -> dict[str, list[dict[str, Any]]]:  # noqa: ANN001
    """What the Learning tool can open: incidents, hand-written postmortems and anything saved."""
    seen: set[str] = set()
    saved = {p["doc_key"]: p for p in rt.store.postmortems()}

    def view(key: str, title: str, service: str | None, status: str | None) -> dict[str, Any]:
        seen.add(key)
        p = saved.get(key)
        return {"key": key, "title": title, "service": service, "status": status,
                "version": p["version"] if p else None, "review_state": p["review_state"] if p else None}

    incidents = [view(r.id, r.incident.alertname, r.incident.service, r.status)
                 for r in rt.store.list_incidents(status="active", limit=200)
                 + rt.store.list_incidents(status="resolved", limit=50)]
    manual = [view(m["doc_key"], m["title"], m["service"], None) for m in rt.store.manual_docs()]
    other = [view(k, p["title"], None, None) for k, p in saved.items() if k not in seen]
    return {"incidents": incidents, "manual": manual, "other": other}
