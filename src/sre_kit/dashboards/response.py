"""Response: who is on it, who needs to know, and what happens next?

Nine tiles: Active incidents, On-call, Paging, Slack and Teams, Roles and tasks, Updates,
Status page, Follow-ups and Delivery health.

A background worker runs the escalation loop every few seconds (see
``sre_kit.response.engine``); it pages only from the copy that holds the lease, so a
second copy never pages twice. In demo mode every send is simulated. Public status
updates are never automatic: the dashboard shows the exact text after the server's
check, and a named person approves that exact text. Nothing here changes a live system;
fixes link to the Mitigation tool. Every change is a POST behind the dashboard guard.
"""

from __future__ import annotations

import logging
import os
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from sre_kit import incidents as actions
from sre_kit.dashboards.base import ToolContext, check_id, tool_url
from sre_kit.response import oncall
from sre_kit.response.engine import CHECKLISTS, ROLES, TICK_SECONDS, ResponseError, ResponseService
from sre_kit.response.providers import FAILED, STATUS_TEXT, mask
from sre_kit.response.updates import AUDIENCES, IMPACT_TEXT, IMPACTS, PUBLIC_STATES, components_for, default_impact
from sre_kit.store import iso, parse_ts, utcnow

log = logging.getLogger("sre_kit.response")

STATE_TEXT = {"ready": "Ready", "needs_attention": "Needs attention", "done": "Done", "unknown": "Unknown",
              "not_connected": "Not connected"}
TILES = [("active", "Active incidents"), ("oncall", "On-call"), ("paging", "Paging"), ("chat", "Slack and Teams"),
         ("roles", "Roles and tasks"), ("updates", "Updates"), ("status", "Status page"), ("followups", "Follow-ups"),
         ("delivery", "Delivery health")]
CHANNELS = ("ntfy", "email", "sms", "voice", "pagerduty", "slack", "teams", "heartbeat")


def _tile(key: str, state: str, line: str, reason: str = "") -> dict[str, Any]:
    return {"key": key, "title": dict(TILES)[key], "state": state, "state_text": STATE_TEXT[state], "line": line,
            "reason": reason}


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _mins(delta: timedelta) -> str:
    m = int(delta.total_seconds() // 60)
    return f"{m} min" if m < 120 else f"{m // 60} h {m % 60} min"


# --- the worker -------------------------------------------------------------------------------------

class Worker:
    """The escalation loop and Slack Socket Mode, on background threads."""

    def __init__(self, ctx: ToolContext, svc: ResponseService | None = None) -> None:
        self.ctx = ctx
        self.svc = svc or ResponseService(ctx.rt)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_tick: str | None = None
        self.last: dict[str, Any] | None = None
        self.error: str | None = None
        self.enabled = os.environ.get("SRE_KIT_RESPONSE_WORKER", "on").lower() not in ("off", "0", "false")
        self.socket: Any = None

    def start(self) -> None:
        if not self.enabled or (self._thread and self._thread.is_alive()):
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="response-worker", daemon=True)
        self._thread.start()
        if not self.ctx.demo:
            from sre_kit.response.slack import SocketMode

            self.socket = SocketMode(self.svc)
            if self.socket.ready()[0]:
                self.socket.start()

    def tick(self) -> dict[str, Any]:
        try:
            self.last = self.svc.tick()
            self.error = None
        except Exception as exc:  # noqa: BLE001 - shown on the page; the loop keeps going
            log.exception("response tick failed")
            self.error = f"{type(exc).__name__}"
        self.last_tick = iso(utcnow())
        return self.last or {}

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.tick()
            self._stop.wait(TICK_SECONDS)

    def stop(self) -> None:
        self._stop.set()
        if self.socket:
            self.socket.stop()
        if self._thread:
            self._thread.join(5)
        try:
            self.svc.release()
        except Exception:  # noqa: BLE001
            pass

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())


def worker(ctx: ToolContext) -> Worker:
    with ctx.lock:
        for b in ctx.background:
            if isinstance(b, Worker):
                return b
        w = Worker(ctx)
        ctx.background.append(w)
        return w


def start(ctx: ToolContext) -> None:
    worker(ctx).start()


def stop(ctx: ToolContext) -> None:
    for b in ctx.background:
        if isinstance(b, Worker):
            b.stop()


# --- state -----------------------------------------------------------------------------------------

def _person(rc: Any, key: str | None) -> dict[str, Any] | None:
    if not key or key not in rc.people:
        return None
    p = rc.people[key]
    return {"key": key, "name": p.name, "timezone": p.timezone, "channels": oncall.reachable(rc, key)}


def _oncall(svc: ResponseService, now: datetime) -> dict[str, Any]:
    rc = svc.rc
    ovs = svc.rs.overrides(now=now)
    rots = []
    for key, rot in rc.rotations.items():
        cur, nxt = oncall.who(rc, key, now, ovs)
        rots.append({
            "key": key, "timezone": rot.timezone, "members": [_person(rc, m) for m in rot.members],
            "shift_hours": rot.shift_hours, "hours": rot.hours, "days": rot.days,
            "now": {"person": _person(rc, cur.person), "source": cur.source, "since": iso(cur.since) if cur.since else None,
                    "until": iso(cur.until) if cur.until else None,
                    "until_local": oncall.local_text(cur.until, rot.timezone) if cur.until else None},
            "next": ({"person": _person(rc, nxt.person), "source": nxt.source,
                      "since": iso(nxt.since) if nxt.since else None,
                      "since_local": oncall.local_text(nxt.since, rot.timezone) if nxt.since else None}
                     if nxt else None),
        })
    gaps = oncall.gaps(rc, now, ovs, days=7)
    def gap_text(g: dict[str, Any]) -> str:
        span = f"{g['start'].strftime('%a %H:%M')} to {g['end'].strftime('%a %H:%M')} UTC"
        return f"{g['name']}: {g['reason']} ({span})"

    return {"rotations": rots, "gaps": [{**g, "start": iso(g["start"]), "end": iso(g["end"]), "text": gap_text(g),
                                         # a rotation with set hours is empty outside them by design
                                         "planned": g["kind"] == "rotation" and g["reason"] == "outside its cover hours"}
                                        for g in gaps],
            "overrides": svc.rs.override_rows(now),
            "people": [{"key": k, "name": p.name, "timezone": p.timezone, "channels": oncall.reachable(rc, k)}
                       for k, p in rc.people.items()],
            "escalation": [{"targets": s.targets, "wait_minutes": s.wait_minutes} for s in rc.escalation]}


def _incident_row(svc: ResponseService, rec: Any, now: datetime) -> dict[str, Any]:
    esc = svc.rs.escalation(rec.id)
    roles = svc.rs.roles(rec.id)
    due = svc.next_due(rec)
    return {"id": rec.id, "service": rec.incident.service, "severity": rec.incident.severity.value,
            "title": rec.incident.summary or rec.incident.alertname, "status": rec.status,
            "lead": svc.lead_name(rec), "roles": {k: v["person"] for k, v in roles.items()},
            "created_at": iso(rec.created_at), "open_for": _mins(now - rec.created_at),
            "next_update_due": iso(due) if due else None, "update_overdue": bool(due and now >= due),
            "pages": svc.pages(rec), "escalation": esc, "channel": svc.rs.channel(rec.id, "slack")}


def _escalation_view(svc: ResponseService, rec: Any, now: datetime) -> dict[str, Any]:
    esc = svc.rs.escalation(rec.id)
    attempts = svc.rs.attempts(rec.id, limit=200, test=False)
    for a in attempts:
        a["status_text"] = STATUS_TEXT.get(a["status"], "Unknown")
        a["person_name"] = svc.rc.people[a["person"]].name if a["person"] in svc.rc.people else a["person"]
    ovs = svc.rs.overrides(now=now)
    steps = []
    for i, s in enumerate(svc.rc.escalation):
        people, empty = oncall.resolve_targets(svc.rc, s.targets, now, ovs)
        steps.append({"index": i, "targets": s.targets, "wait_minutes": s.wait_minutes,
                      "now": [svc.rc.people[p].name for p in people], "empty": empty})
    return {"escalation": esc, "attempts": attempts, "steps": steps, "handoff": svc.rc.handoff,
            "pages": svc.pages(rec), "page_severities": [s.value for s in svc.rc.page_severities]}


def _delivery(svc: ResponseService, ctx: ToolContext) -> dict[str, Any]:
    p = svc.providers
    health = svc.rs.health()
    rows = []
    for ch in CHANNELS:
        if ch in p.paging:
            ready = p.paging[ch].ready()
        elif ch == "pagerduty":
            ready = p.pagerduty.ready()
        elif ch == "heartbeat":
            ready = p.heartbeat.ready()
        else:
            ready = (p.slack if ch == "slack" else p.teams).ready()
        h = health.get(ch, {})
        rows.append({"channel": ch, "ready": ready[0], "ready_detail": ready[1], **h})
    failed_pages = [a | {"status_text": STATUS_TEXT.get(a["status"], "Unknown")}
                    for a in svc.rs.attempts(status=FAILED, limit=30) if a["person"]]
    out = svc.rs.outbox(limit=200)
    hb_ok, hb_why = p.heartbeat.ready()
    return {"channels": rows, "failed_pages": failed_pages,
            "queued": [o for o in out if o["status"] == "queued"],
            "failed_messages": [o for o in out if o["status"] == "failed"],
            "heartbeat": {"configured": hb_ok, "detail": hb_why, "last": health.get("heartbeat"),
                          "url": None if ctx.demo else mask(os.environ.get(svc.rc.heartbeat.url_env)),
                          "interval_seconds": svc.rc.heartbeat.interval_seconds},
            "test_command": "sre-kit response test-page --channel <channel> --to <person>"}


def _status(svc: ResponseService) -> dict[str, Any]:
    from sre_kit.response import statuspage

    now = utcnow()
    sp = svc.rc.status_page
    built = svc.store.get_meta("resp_status_built_at")
    return {"public": statuspage.model(svc.config, svc.store, svc.rs, "public", now),
            "internal": statuspage.model(svc.config, svc.store, svc.rs, "internal", now),
            "components": [{"key": k, "name": c.name, "services": c.services} for k, c in sp.components.items()],
            "output_dir": sp.output_dir, "public_url": sp.public_url, "internal_auto": sp.internal_auto,
            "built_at": built, "impacts": IMPACT_TEXT, "states": PUBLIC_STATES}


def _followups(store: Any, now: datetime) -> list[dict[str, Any]]:
    out = []
    for a in store.action_items():
        if a["status"] == "done":
            continue
        due = parse_ts(a["due"] + "T00:00:00Z") if a["due"] and len(a["due"]) == 10 else parse_ts(a["due"]) if a["due"] else None
        out.append({"id": a["id"], "doc_key": a["doc_key"], "title": a["title"], "owner": a["owner"], "due": a["due"],
                    "status": a["status"], "overdue": bool(due and due < now), "no_owner": not a["owner"],
                    "no_due": not a["due"]})
    return out


def tiles(ctx: ToolContext, svc: ResponseService, w: Worker, now: datetime) -> list[dict[str, Any]]:
    rc = svc.rc
    store = svc.store
    out = []
    recs = [r for r in store.list_incidents(limit=200) if r.status != "resolved"]
    overdue = [r for r in recs if (d := svc.next_due(r)) and now >= d]
    no_lead = [r for r in recs if not svc.lead_name(r)]
    if not recs:
        out.append(_tile("active", "done", "No open incidents", "New incidents appear here as they open"))
    else:
        st = "needs_attention" if overdue or no_lead or any(r.status == "open" for r in recs) else "ready"
        bits = [_plural(len(recs), "open incident")]
        if overdue:
            bits.append(f"{len(overdue)} update overdue")
        if no_lead:
            bits.append(f"{len(no_lead)} without a lead")
        out.append(_tile("active", st, ", ".join(bits), "Newest: " + recs[0].id))
    # on-call
    if not rc.rotations:
        out.append(_tile("oncall", "not_connected", "No rotations set up", "Add response.people and "
                         "response.rotations to the config"))
    else:
        oc = _oncall(svc, now)
        names = [f"{r['key']}: {r['now']['person']['name'] if r['now']['person'] else 'nobody'}"
                 for r in oc["rotations"]]
        gaps = [g for g in oc["gaps"] if not g["planned"]]
        planned = len(oc["gaps"]) - len(gaps)
        extra = f" ({_plural(planned, 'planned gap')} outside set cover hours)" if planned else ""
        out.append(_tile("oncall", "needs_attention" if gaps else "done", "; ".join(names[:3]),
                         (f"{_plural(len(gaps), 'gap')} in cover in the next 7 days: {gaps[0]['text']}" if gaps
                          else "No unplanned gaps in cover in the next 7 days") + extra))
    # paging
    escs = svc.rs.escalations()
    live = [e for e in escs if e["state"] == "paging"]
    if not rc.escalation and rc.handoff == "none":
        out.append(_tile("paging", "not_connected", "No escalation policy", "Set response.escalation: nobody is "
                         "paged until you do"))
    elif not w.enabled:
        out.append(_tile("paging", "unknown", "The paging loop is off", "SRE_KIT_RESPONSE_WORKER=off: escalation "
                         "timers are not running in this copy"))
    elif w.error:
        out.append(_tile("paging", "unknown", "The paging loop failed", w.error))
    elif live:
        held = [e for e in live if (e["note"] or "").startswith("held")]
        out.append(_tile("paging", "needs_attention", f"{_plural(len(live), 'incident')} waiting for an "
                         "acknowledgment", held[0]["note"] if held else (live[0]["note"] or "")))
    elif w.last and not w.last.get("leader"):
        out.append(_tile("paging", "ready", "Another copy is paging", f"held by {w.last.get('holder')}; this copy "
                         "waits and takes over if it stops"))
    else:
        acked = [e for e in escs if e["state"] == "acknowledged"]
        out.append(_tile("paging", "done" if escs else "ready", "Nobody waiting to be paged",
                         f"{_plural(len(acked), 'escalation')} acknowledged" if escs else
                         "Page-severity incidents are paged as they open"))
    # chat
    slack_ok, slack_why = svc.providers.slack.ready()
    teams_ok, _ = svc.providers.teams.ready()
    queued = svc.rs.outbox(status="queued", limit=500)
    failed_msgs = svc.rs.outbox(status="failed", limit=500)
    if not slack_ok and not teams_ok:
        out.append(_tile("chat", "not_connected", "Slack and Teams are not set up", slack_why))
    elif queued or failed_msgs:
        out.append(_tile("chat", "needs_attention", f"{len(queued)} queued, {len(failed_msgs)} failed",
                         "Messages wait in the queue while the chat service is down; the incident goes on"))
    else:
        linked = len(svc.rs.channel_ids("slack"))
        out.append(_tile("chat", "ready", f"{_plural(linked, 'incident channel')}",
                         "Slack" + (" and Teams" if teams_ok else "") + (" (simulated in demo)" if ctx.demo else "")))
    # roles
    missing = []
    for r in recs:
        have = svc.rs.roles(r.id)
        missing += [f"{r.id}: {ROLES[k]}" for k in ROLES if k not in have]
    if not recs:
        out.append(_tile("roles", "done", "No open incidents", "Roles and checklists appear for each open incident"))
    else:
        out.append(_tile("roles", "needs_attention" if missing else "done",
                         f"{len(missing)} role{'s' if len(missing) != 1 else ''} not assigned" if missing else
                         "Every role assigned", missing[0] if missing else "Checklists and hand-over notes inside"))
    # updates
    if not recs:
        out.append(_tile("updates", "done", "Nothing due", "Drafts for responders, managers and customers"))
    elif overdue:
        out.append(_tile("updates", "needs_attention", f"{_plural(len(overdue), 'update')} overdue",
                         f"{overdue[0].id} was due {(svc.next_due(overdue[0]) or now).strftime('%H:%M UTC')}"))
    else:
        nxt = min(svc.next_due(r) for r in recs)
        out.append(_tile("updates", "ready", f"Next due {nxt.strftime('%H:%M UTC')}",
                         f"in {_mins(nxt - now)}; drafts are ready to edit"))
    # status page
    sp = rc.status_page
    if not sp.components:
        out.append(_tile("status", "not_connected", "No components", "Add response.status_page.components"))
    else:
        pub = [e for e in svc.rs.status_entries("public") if e["kind"] == "incident"]
        unpublished = [r for r in recs if r.incident.severity.value == "page"
                       and not any(e["incident_id"] == r.id for e in pub)]
        built = store.get_meta("resp_status_built_at")
        if unpublished:
            out.append(_tile("status", "needs_attention", f"{_plural(len(unpublished), 'page incident')} not on the "
                             "public page", "Public updates are never automatic: draft one and approve it"))
        else:
            out.append(_tile("status", "ready", _plural(len(sp.components), "component"),
                             f"Site last built {built[:16].replace('T', ' ')} UTC" if built else
                             "The site has not been built yet: sre-kit response status-page"))
    # follow-ups
    fu = _followups(store, now)
    late = [f for f in fu if f["overdue"] or f["no_owner"]]
    if not fu:
        out.append(_tile("followups", "done", "No open actions", "Actions from the Learning tool appear here"))
    else:
        out.append(_tile("followups", "needs_attention" if late else "ready", _plural(len(fu), "open action"),
                         f"{len([f for f in fu if f['overdue']])} overdue, {len([f for f in fu if f['no_owner']])} "
                         "without an owner"))
    # delivery health
    d = _delivery(svc, ctx)
    bad = [c for c in d["channels"] if c.get("last_fail_at") and (not c.get("last_ok_at")
                                                                    or c["last_fail_at"] > c["last_ok_at"])]
    if not d["heartbeat"]["configured"]:
        out.append(_tile("delivery", "needs_attention", "No heartbeat set up", "Nothing outside this tool will "
                         f"notice if it stops: {d['heartbeat']['detail']}"))
    elif bad or d["failed_messages"] or d["failed_pages"]:
        out.append(_tile("delivery", "needs_attention", f"{len(bad)} channel failing, "
                         f"{len(d['failed_messages']) + len(d['failed_pages'])} failed",
                         (bad[0]["channel"] + ": " + (bad[0].get("last_fail_detail") or "")) if bad else
                         "Retry them from the tile"))
    else:
        tested = [c for c in d["channels"] if c.get("last_test_at")]
        out.append(_tile("delivery", "done" if tested else "ready", "Heartbeat on" +
                         (f", {_plural(len(tested), 'channel')} tested" if tested else ""),
                         "Untested channels: run sre-kit response test-page" if not tested else "Last tests inside"))
    return out


def state(ctx: ToolContext, request: Request, incident: str | None) -> dict[str, Any]:
    w = worker(ctx)
    svc = w.svc
    now = utcnow()
    try:
        t = tiles(ctx, svc, w, now)
    except Exception as exc:  # noqa: BLE001 - every tile Unknown with the reason
        log.exception("response state failed")
        reason = f"{type(exc).__name__}: {exc}"
        return {"tiles": [_tile(k, "unknown", "Couldn't read", reason) for k, _ in TILES], "error": reason}
    recs = svc.store.list_incidents(limit=200)
    active = [_incident_row(svc, r, now) for r in recs if r.status != "resolved"]
    sel = None
    if incident:
        try:
            rec = svc.store.get_incident(incident)
        except KeyError:
            rec = None
        if rec is not None:
            tasks = svc.rs.tasks(rec.id)
            sel = {**_incident_row(svc, rec, now), **_escalation_view(svc, rec, now),
                   "checklists": {role: [{"item": it, "done": bool(tasks.get((role, it), {}).get("done")),
                                          "by": tasks.get((role, it), {}).get("by")} for it in items]
                                  for role, items in CHECKLISTS.items()},
                   "handovers": svc.rs.handovers(rec.id), "updates": svc.rs.updates(rec.id, 50),
                   "drafts": {a: svc.draft(rec.id, a, now) for a in AUDIENCES},
                   "components": components_for(svc.config, rec.incident.service), "impact": default_impact(rec),
                   "outbox": svc.rs.outbox(incident_id=rec.id, limit=50),
                   "chat_timeline": [{"ts": iso(e.ts), "author": e.author, "text": e.text}
                                     for e in svc.store.timeline(rec.id) if e.kind == "chat"][-30:]}
    return {"tiles": t, "now": iso(now), "demo": ctx.demo, "active": active, "selected": sel,
            "oncall": _oncall(svc, now), "delivery": _delivery(svc, ctx), "status": _status(svc),
            "followups": _followups(svc.store, now),
            "learning_url": tool_url(ctx, request, "learning"), "mitigation_url": tool_url(ctx, request, "mitigation"),
            "worker": {"enabled": w.enabled, "running": w.running, "last_tick": w.last_tick, "error": w.error,
                       "leader": (w.last or {}).get("leader"), "holder": (svc.rs.lease("response-worker") or {}).get("holder"),
                       "socket": getattr(w.socket, "state", None) if w.socket else None},
            "roles": ROLES, "audiences": AUDIENCES, "impacts": IMPACTS, "public_states": PUBLIC_STATES,
            "update_interval_minutes": svc.rc.update_interval_minutes,
            "slack": {"ready": svc.providers.slack.ready()[0], "detail": svc.providers.slack.ready()[1]},
            "teams": {"ready": svc.providers.teams.ready()[0], "detail": svc.providers.teams.ready()[1]}}


# --- routes ------------------------------------------------------------------------------------------

class ActorBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor: str = Field(default="", max_length=64)


class IncidentBody(ActorBody):
    incident_id: str = Field(max_length=80)


class RetryBody(ActorBody):
    kind: str = Field(pattern="^(page|message)$")
    id: int


class OverrideBody(ActorBody):
    rotation: str = Field(max_length=40)
    person: str = Field(max_length=40)
    start: datetime
    end: datetime
    reason: str = Field(default="", max_length=200)


class SwapBody(ActorBody):
    rotation: str = Field(max_length=40)
    a: str = Field(max_length=40)
    a_start: datetime
    a_end: datetime
    b: str = Field(max_length=40)
    b_start: datetime
    b_end: datetime
    reason: str = Field(default="", max_length=200)


class CancelBody(ActorBody):
    id: int


class RoleBody(IncidentBody):
    role: str = Field(max_length=10)
    person: str = Field(max_length=64)


class HandoverBody(RoleBody):
    note: str = Field(max_length=2000)


class TaskBody(IncidentBody):
    role: str = Field(max_length=10)
    item: str = Field(max_length=200)
    done: bool


class LinkBody(IncidentBody):
    channel_id: str = Field(max_length=24)


class MessageBody(IncidentBody):
    text: str = Field(max_length=3000)


class UpdateBody(IncidentBody):
    audience: str = Field(max_length=12)
    text: str = Field(max_length=4000)


class PreviewBody(ActorBody):
    text: str = Field(max_length=4000)
    title: str = Field(default="", max_length=200)


class ApproveBody(IncidentBody):
    text: str = Field(max_length=4000)
    sha256: str = Field(max_length=64)
    title: str = Field(max_length=200)
    state: str = Field(max_length=20)
    impact: str = Field(max_length=20)
    components: list[str] = Field(default_factory=list, max_length=30)
    accept_flags: bool = False


class MaintenanceBody(ActorBody):
    title: str = Field(max_length=200)
    body: str = Field(max_length=4000)
    components: list[str] = Field(default_factory=list, max_length=30)
    starts: datetime
    ends: datetime
    visibility: str = Field(pattern="^(public|internal)$")
    sha256: str = Field(default="", max_length=64)
    accept_flags: bool = False


def _actor(body: ActorBody | None) -> str:
    return actions.actor_name(body.actor if body else None, "response dashboard")


def _person_actor(body: ActorBody) -> str:
    name = actions.actor_name(body.actor, "")
    if not name:
        raise HTTPException(400, "enter your name first")
    return name


def _utc(t: datetime) -> datetime:
    return t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t.astimezone(timezone.utc)


def routes(ctx: ToolContext) -> APIRouter:
    r = APIRouter(prefix="/api")

    def svc() -> ResponseService:
        return worker(ctx).svc

    def step(fn):  # noqa: ANN001, ANN202
        try:
            return fn()
        except (ResponseError, actions.ActionError) as exc:
            raise HTTPException(409, str(exc)) from None

    @r.get("/response")
    def get_state(request: Request, incident: str | None = None) -> dict[str, Any]:
        return state(ctx, request, check_id(incident) if incident else None)

    @r.post("/response/ack")
    def ack(body: IncidentBody) -> dict[str, Any]:
        rec = step(lambda: svc().acknowledge(check_id(body.incident_id), actor=_person_actor(body)))
        return {"status": rec.status}

    @r.post("/response/escalate")
    def escalate(body: IncidentBody) -> dict[str, Any]:
        step(lambda: svc().escalate_now(check_id(body.incident_id), actor=_person_actor(body)))
        return {"ok": True}

    @r.post("/response/repage")
    def repage(body: IncidentBody) -> dict[str, Any]:
        step(lambda: svc().repage(check_id(body.incident_id), actor=_person_actor(body)))
        return {"ok": True}

    @r.post("/response/page-anyway")
    def page_anyway(body: IncidentBody) -> dict[str, Any]:
        step(lambda: svc().page_anyway(check_id(body.incident_id), actor=_person_actor(body)))
        return {"ok": True}

    @r.post("/response/retry")
    def retry(body: RetryBody) -> dict[str, Any]:
        s = svc()
        try:
            if body.kind == "page":
                return step(lambda: s.retry_attempt(body.id, actor=_person_actor(body)))
            return step(lambda: s.retry_message(body.id, actor=_person_actor(body)))
        except KeyError:
            raise HTTPException(404, "not found") from None

    @r.post("/response/override")
    def override(body: OverrideBody) -> dict[str, Any]:
        return {"id": step(lambda: svc().add_override(body.rotation, body.person, _utc(body.start), _utc(body.end),
                                                      reason=body.reason, actor=_person_actor(body)))}

    @r.post("/response/swap")
    def swap(body: SwapBody) -> dict[str, Any]:
        return {"swap_id": step(lambda: svc().add_swap(body.rotation, body.a, _utc(body.a_start), _utc(body.a_end),
                                                       body.b, _utc(body.b_start), _utc(body.b_end),
                                                       reason=body.reason, actor=_person_actor(body)))}

    @r.post("/response/override/cancel")
    def cancel(body: CancelBody) -> dict[str, Any]:
        step(lambda: svc().cancel_override(body.id, actor=_person_actor(body)))
        return {"ok": True}

    @r.post("/response/role")
    def role(body: RoleBody) -> dict[str, Any]:
        step(lambda: svc().assign_role(check_id(body.incident_id), body.role, body.person, actor=_person_actor(body)))
        return {"ok": True}

    @r.post("/response/handover")
    def handover(body: HandoverBody) -> dict[str, Any]:
        step(lambda: svc().handover(check_id(body.incident_id), body.role, body.person, body.note,
                                    actor=_person_actor(body)))
        return {"ok": True}

    @r.post("/response/task")
    def task(body: TaskBody) -> dict[str, Any]:
        step(lambda: svc().set_task(check_id(body.incident_id), body.role, body.item, body.done, actor=_actor(body)))
        return {"ok": True}

    @r.post("/response/channel/create")
    def create_channel(body: IncidentBody) -> dict[str, Any]:
        return step(lambda: svc().create_channel(check_id(body.incident_id), actor=_person_actor(body)))

    @r.post("/response/channel/link")
    def link_channel(body: LinkBody) -> dict[str, Any]:
        return step(lambda: svc().link_channel(check_id(body.incident_id), body.channel_id.strip(),
                                               actor=_person_actor(body)))

    @r.post("/response/channel/invite")
    def invite(body: IncidentBody) -> dict[str, Any]:
        return {"invited": step(lambda: svc().invite(check_id(body.incident_id), actor=_person_actor(body)))}

    @r.post("/response/message")
    def record(body: MessageBody) -> dict[str, Any]:
        return {"id": step(lambda: svc().record_message(check_id(body.incident_id), body.text,
                                                        author=_person_actor(body), source="dashboard"))}

    @r.post("/response/update")
    def update(body: UpdateBody) -> dict[str, Any]:
        return step(lambda: svc().post_update(check_id(body.incident_id), body.audience, body.text,
                                              actor=_person_actor(body)))

    @r.post("/response/public/preview")
    def preview(body: PreviewBody) -> dict[str, Any]:
        s = svc()
        out = s.preview_public(body.text)
        out["title"] = s.preview_public(body.title)["text"].rstrip(".") if body.title.strip() else ""
        return out

    @r.post("/response/public/approve")
    def approve(body: ApproveBody) -> dict[str, Any]:
        return step(lambda: svc().approve_public(
            check_id(body.incident_id), text=body.text, text_sha=body.sha256, title=body.title, state=body.state,
            impact=body.impact, components=body.components, accept_flags=body.accept_flags,
            actor=_person_actor(body)))

    @r.post("/response/maintenance")
    def maintenance(body: MaintenanceBody) -> dict[str, Any]:
        return {"id": step(lambda: svc().add_maintenance(
            title=body.title, body=body.body, components=body.components, starts=_utc(body.starts),
            ends=_utc(body.ends), visibility=body.visibility, text_sha=body.sha256, accept_flags=body.accept_flags,
            actor=_person_actor(body)))}

    @r.post("/response/status/build")
    def build_status(body: ActorBody) -> dict[str, Any]:
        from sre_kit.response import statuspage

        s = svc()
        out_dir = s.rc.status_page.output_dir
        if not out_dir:
            raise HTTPException(409, "set response.status_page.output_dir (where the static site is written)")
        from pathlib import Path

        written = statuspage.build(s.config, s.store, s.rs, Path(out_dir), utcnow())
        count = sum(len(v) for v in written.values())
        s.store.set_meta("resp_status_built_at", iso(utcnow()))
        s.store.audit("response.status_page", "built", actor=_actor(body), files=count)
        return {"written": count, "output_dir": out_dir}

    return r


# --- coverage, progress and the overview ---------------------------------------------------------------

CAPABILITIES = [
    ("active", "Active incidents: severity, lead, roles, state, next update and time open"),
    ("oncall", "On-call: rotations, time zones, daylight saving, overrides, swaps and gaps"),
    ("paging", "Paging: escalation with waits, acknowledge, escalate and re-page"),
    ("slack", "Slack: incident channels, /incident commands over Socket Mode, timeline messages"),
    ("teams", "Teams: outgoing notifications"),
    ("roles", "Roles and tasks: lead, communications, operations, checklists, hand-overs"),
    ("updates", "Updates: drafts for responders, managers and customers, with reminders"),
    ("status", "Status page: static public and internal sites with RSS"),
    ("followups", "Follow-ups from the Learning tool"),
    ("delivery", "Delivery health: channel tests, heartbeat, failed messages with retry"),
]


def _connected(ctx: ToolContext, svc: ResponseService, key: str) -> tuple[bool, str]:
    if ctx.demo:
        return False, "demo mode: every send is simulated"
    p, rc = svc.providers, svc.rc
    if key == "paging":
        ready = [c for c, prov in p.paging.items() if prov.ready()[0]]
        if rc.handoff == "pagerduty":
            return p.pagerduty.ready()[0], "hand-off to PagerDuty: " + p.pagerduty.ready()[1]
        return (bool(ready) and bool(rc.escalation),
                (f"providers ready: {', '.join(sorted(set(ready)))}" if ready else "no paging provider is set up")
                + ("" if rc.escalation else "; no escalation policy"))
    if key == "slack":
        return p.slack.ready()[0], p.slack.ready()[1]
    if key == "teams":
        return p.teams.ready()[0], p.teams.ready()[1]
    if key == "oncall":
        return bool(rc.rotations), _plural(len(rc.rotations), "rotation") if rc.rotations else "no rotations"
    if key == "status":
        sp = rc.status_page
        return (bool(sp.components and sp.output_dir),
                f"writes to {sp.output_dir}" if sp.output_dir else "response.status_page.output_dir is not set")
    if key == "delivery":
        return p.heartbeat.ready()[0], p.heartbeat.ready()[1]
    return True, "built in"


def coverage(ctx: ToolContext) -> list[dict[str, Any]]:
    svc = worker(ctx).svc
    proofs = ctx.rt.store.proofs("response")
    items = []
    for key, title in CAPABILITIES:
        try:
            connected, detail = _connected(ctx, svc, key)
        except Exception as exc:  # noqa: BLE001
            connected, detail = False, f"couldn't check: {type(exc).__name__}"
        proof = proofs.get(key)
        items.append({"capability": title, "key": key, "built": True, "built_detail": "tile and API",
                      "connected": connected, "connected_detail": detail, "proven": proof is not None,
                      "proven_at": proof["proven_at"] if proof else None,
                      "proven_detail": proof["environment"] if proof else
                      "tested with fake providers only; never sent for real"})
    return items


def progress(ctx: ToolContext, rec: Any) -> dict[str, str]:
    svc = worker(ctx).svc
    if rec.status == "resolved":
        return {"state": "done", "text": "Resolved"}
    esc = svc.rs.escalation(rec.id)
    if esc and esc["state"] == "paging":
        return {"state": "needs_attention", "text": "Paging: not acknowledged"}
    due = svc.next_due(rec)
    if due and utcnow() >= due:
        return {"state": "needs_attention", "text": "Update overdue"}
    if not svc.lead_name(rec):
        return {"state": "needs_attention", "text": "No lead"}
    return {"state": "ready", "text": f"Lead {svc.lead_name(rec)}"}


def overview(ctx: ToolContext) -> dict[str, Any]:
    root = ctx.root or ""
    svc = worker(ctx).svc
    recs = [r for r in svc.store.list_incidents(limit=200) if r.status != "resolved"]
    paging = [e for e in svc.rs.escalations("paging")]
    now = utcnow()
    overdue = [r for r in recs if (d := svc.next_due(r)) and now >= d]
    hb = svc.providers.heartbeat.ready()[0]
    parts, nxt = [], None
    if paging:
        parts.append(f"{_plural(len(paging), 'incident')} not acknowledged")
        nxt = {"text": f"Acknowledge {paging[0]['incident_id']}",
               "url": f"{root}/?incident={paging[0]['incident_id']}&tile=paging"}
    if overdue:
        parts.append(f"{_plural(len(overdue), 'update')} overdue")
        nxt = nxt or {"text": f"Post an update on {overdue[0].id}", "url": f"{root}/?incident={overdue[0].id}&tile=updates"}
    if not hb:
        parts.append("no heartbeat set up")
        nxt = nxt or {"text": "Set up a heartbeat", "url": f"{root}/?tile=delivery"}
    if not parts:
        return {"state": "done" if not recs else "ready", "state_text": STATE_TEXT["done" if not recs else "ready"],
                "attention": 0, "needs": f"{_plural(len(recs), 'open incident')}, all acknowledged" if recs
                else "No open incidents", "next_action": None, "open_incidents": len(recs)}
    return {"state": "needs_attention", "state_text": STATE_TEXT["needs_attention"],
            "attention": len(paging) + len(overdue) + (0 if hb else 1), "needs": "; ".join(parts),
            "next_action": nxt, "open_incidents": len(recs)}
