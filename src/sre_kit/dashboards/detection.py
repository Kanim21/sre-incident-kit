"""Detection: is something wrong, and how urgent is it?

A background thread evaluates every signal on ``poll.interval_seconds`` (5 s in demo),
stores the readings and, only when ``poll.open_incidents`` is true, opens incidents for
Firing checks (see :mod:`sre_kit.poller`). The board is served from the last evaluation,
so a slow Prometheus never blocks the page, and an evaluation that fails leaves the last
good board marked stale with the reason.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from sre_kit import incidents as actions
from sre_kit.dashboards.base import ToolContext, check_id, tool_url
from sre_kit.models import utcnow
from sre_kit.poller import PollOutcome, poll_once
from sre_kit.signals import GROUPS, HOW_TO_CONNECT, STATE_RANK, CheckResult, summarize

log = logging.getLogger("sre_kit.detection")

#: Detection's names for the five tile states
STATE_TEXT = {"firing": "Firing", "warning": "Warning", "healthy": "Healthy", "unknown": "Unknown",
              "not_configured": "Not connected"}
#: a board older than this many intervals is shown as stale
STALE_INTERVALS = 3


class Refresher(threading.Thread):
    """Evaluates the signals on an interval; keeps the last outcome and error."""

    def __init__(self, ctx: ToolContext, interval: float) -> None:
        super().__init__(name="detection-refresh", daemon=True)
        self.ctx, self.interval = ctx, interval
        self.stop_event = threading.Event()
        self.wake = threading.Event()
        self.eval_lock = threading.Lock()
        self.last: PollOutcome | None = None
        self.last_ok_at: datetime | None = None
        self.last_error: str | None = None
        self.last_error_at: datetime | None = None
        self.running = False

    def refresh(self) -> PollOutcome | None:
        """Evaluate now (one at a time). Newly opened incidents are triaged in the background."""
        with self.eval_lock:
            self.running = True
            try:
                out = poll_once(self.ctx.rt, triage=False)
                self.last, self.last_ok_at, self.last_error = out, out.at, None
                if out.opened:
                    triage_later(self.ctx, out.opened)
                return out
            except Exception as exc:  # noqa: BLE001 - shown on the board, never fatal
                self.last_error, self.last_error_at = f"{type(exc).__name__}: {exc}", utcnow()
                log.warning("signal evaluation failed: %s", self.last_error)
                return None
            finally:
                self.running = False

    def run(self) -> None:
        while not self.stop_event.is_set():
            self.refresh()
            self.wake.wait(self.interval)
            self.wake.clear()

    def stop(self) -> None:
        self.stop_event.set()
        self.wake.set()


def triage_later(ctx: ToolContext, incident_ids: list[str]) -> None:
    """Triage new incidents off the request path (the evidence never waits for the LLM)."""

    def work() -> None:
        for inc_id in incident_ids:
            try:
                ctx.rt.triage(inc_id, actor="detection")
            except Exception as exc:  # noqa: BLE001 - recorded on the incident as Triage incomplete
                log.warning("triage of %s failed: %s", inc_id, exc)

    threading.Thread(target=work, name="detection-triage", daemon=True).start()


def _check_view(r: CheckResult) -> dict[str, Any]:
    return {"check": r.check, "title": r.title, "service": r.service, "state": r.state,
            "state_text": STATE_TEXT[r.state], "value": r.value_text(), "threshold": r.threshold_text(),
            "reason": r.reason, "query": r.query, "source": r.source, "connect_key": r.connect_key,
            "trend": [None if v is None or v != v else v for v in r.trend], "data_age_seconds": r.data_age_seconds,
            "evaluated_at": r.evaluated_at.isoformat()}


def board(results: list[CheckResult]) -> list[dict[str, Any]]:
    """One tile per group: its single state, worst service, value vs threshold, trend and data age."""
    tiles = []
    for g in summarize(results):
        w = g.worst
        connect = sorted({r.connect_key for r in g.checks if r.connect_key})
        if g.state == "not_configured":
            headline = (w.reason if w else "No checks in this group")
        elif w is not None:
            headline = w.reason
        else:
            headline = ""
        tiles.append({
            "group": g.group, "title": g.title, "state": g.state, "state_text": STATE_TEXT[g.state],
            "worst_service": g.worst_service, "worst_check": w.title if w else None,
            "value": w.value_text() if w and g.state != "not_configured" else None,
            "threshold": w.threshold_text() if w and g.state != "not_configured" else None,
            "reason": headline, "trend": _check_view(w)["trend"] if w else [],
            "data_age_seconds": w.data_age_seconds if w else None, "counts": g.counts,
            "connect": connect, "checks": [_check_view(r) for r in sorted(
                g.checks, key=lambda r: (-["not_configured", "healthy", "unknown", "warning", "firing"].index(r.state),
                                         r.check, r.service))],
        })
    return tiles


class ActorBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor: str = Field(default="", max_length=64)


class SeverityBody(ActorBody):
    severity: str = Field(max_length=16)


class ResolveBody(ActorBody):
    note: str = Field(default="", max_length=500)


class CreateBody(ActorBody):
    service: str = Field(max_length=63)
    severity: str = Field(max_length=16)
    title: str = Field(max_length=200)


class DemoSignalBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    group: str = Field(max_length=32)
    action: str = Field(pattern="^(fire|recover)$")


def _actor(body: ActorBody | None) -> str:
    return actions.actor_name(body.actor if body else None, "detection dashboard")


def _interval(ctx: ToolContext) -> float:
    return 5.0 if ctx.demo else float(ctx.rt.config.poll.interval_seconds)


def _refresher(ctx: ToolContext) -> Refresher:
    with ctx.lock:
        if not ctx.background:
            ctx.background.append(Refresher(ctx, _interval(ctx)))
        return ctx.background[0]


def _current(ctx: ToolContext) -> tuple[list[CheckResult], datetime | None, str]:
    """The latest evaluation, or the stored readings before the first one finishes."""
    ref = _refresher(ctx)
    if ref.last is not None:
        return ref.last.results, ref.last.at, "live evaluation"
    results = [CheckResult.model_validate(x) for x in ctx.rt.store.latest_readings()]
    at = max((x.evaluated_at for x in results), default=None)
    return results, at, "stored readings" if results else "none"


def routes(ctx: ToolContext) -> APIRouter:
    r = APIRouter(prefix="/api")
    rt = ctx.rt

    @r.get("/board")
    def get_board() -> dict[str, Any]:
        ref = _refresher(ctx)
        now = utcnow()
        results, at, source = _current(ctx)
        age = (now - at).total_seconds() if at else None
        stale = age is not None and age > STALE_INTERVALS * ref.interval
        tiles = board(results) if results else []
        counts: dict[str, int] = {}
        for t in tiles:
            counts[t["state"]] = counts.get(t["state"], 0) + 1
        active = rt.store.list_incidents(status="active", limit=500)
        return {
            "mode": "demo" if ctx.demo else "live", "evaluated_at": at.isoformat() if at else None,
            "age_seconds": age, "stale": stale, "interval_seconds": ref.interval, "refreshing": ref.running,
            "source": source, "error": ref.last_error,
            "error_at": ref.last_error_at.isoformat() if ref.last_error_at else None,
            "counts": counts, "tiles": tiles, "open_incidents": len(active),
            "unacknowledged": sum(1 for i in active if i.status == "open"),
            "opens_incidents": rt.config.poll.open_incidents,
            "groups": [{"group": k, "title": t} for k, t in GROUPS],
        }

    @r.post("/refresh")
    def refresh() -> dict[str, Any]:
        out = _refresher(ctx).refresh()
        return {"ok": out is not None, "error": _refresher(ctx).last_error}

    @r.get("/help/{key}")
    def help_text(key: str) -> dict[str, str]:
        if key not in HOW_TO_CONNECT:
            raise HTTPException(404, "no such topic")
        return {"key": key, "text": HOW_TO_CONNECT[key]}

    @r.get("/help")
    def help_index() -> dict[str, Any]:
        return {"topics": [{"key": k, "text": v} for k, v in HOW_TO_CONNECT.items()]}

    @r.get("/incidents")
    def list_incidents(request: Request) -> dict[str, Any]:
        active = rt.store.list_incidents(status="active", limit=200)
        recent = rt.store.list_incidents(status="resolved", limit=20)
        nxt = ctx.spec.next
        from sre_kit.dashboards.tools import built_tools

        triage_on = nxt is not None and any(t.key == nxt for t in built_tools())

        def view(rec):  # noqa: ANN001, ANN202
            v = actions.incident_view(rec)
            v["next_url"] = tool_url(ctx, request, nxt, incident=rec.id) if triage_on else None
            return v

        services = sorted(rt.config.services)
        return {"active": [view(i) for i in active], "recent": [view(i) for i in recent], "services": services,
                "severities": ["page", "ticket", "info"]}

    @r.get("/incidents/{incident_id}")
    def incident(incident_id: str, request: Request) -> dict[str, Any]:
        rec = rt.store.get_incident(check_id(incident_id))
        out = actions.incident_view(rec)
        out["timeline"] = [{"ts": e.ts.isoformat(), "kind": e.kind, "text": e.display_text, "author": e.author,
                            "hidden": e.hidden} for e in rt.store.timeline(rec.id, include_hidden=False)]
        out["alerts"] = [{"fingerprint": a.fingerprint, "alertname": a.alertname, "status": a.status,
                          "starts_at": a.starts_at.isoformat(), "last_seen": a.last_seen.isoformat(),
                          "receive_count": a.receive_count, "labels": a.labels, "annotations": a.annotations}
                         for a in rt.store.alerts(rec.id)]
        return out

    def act(fn):  # noqa: ANN001, ANN202
        try:
            return {"incident": actions.incident_view(fn())}
        except actions.ActionError as exc:
            raise HTTPException(409, str(exc)) from None

    @r.post("/incidents")
    def create(body: CreateBody) -> dict[str, Any]:
        try:
            rec = actions.create_manual(rt.store, rt.config, service=body.service, severity=body.severity,
                                        title=body.title, actor=_actor(body))
        except actions.ActionError as exc:
            raise HTTPException(422, str(exc)) from None
        return {"incident": actions.incident_view(rec)}

    @r.post("/incidents/{incident_id}/ack")
    def ack(incident_id: str, body: ActorBody | None = None) -> dict[str, Any]:
        return act(lambda: actions.acknowledge(rt.store, check_id(incident_id), actor=_actor(body)))

    @r.post("/incidents/{incident_id}/severity")
    def severity(incident_id: str, body: SeverityBody) -> dict[str, Any]:
        return act(lambda: actions.set_severity(rt.store, check_id(incident_id), body.severity, actor=_actor(body)))

    @r.post("/incidents/{incident_id}/resolve")
    def resolve(incident_id: str, body: ResolveBody | None = None) -> dict[str, Any]:
        return act(lambda: actions.resolve(rt.store, check_id(incident_id), actor=_actor(body),
                                           note=body.note if body else ""))

    @r.post("/incidents/{incident_id}/reopen")
    def reopen(incident_id: str, body: ActorBody | None = None) -> dict[str, Any]:
        return act(lambda: actions.reopen(rt.store, check_id(incident_id), actor=_actor(body)))

    def demo_only() -> None:
        if not ctx.demo:
            raise HTTPException(403, "only available in demo mode")

    @r.post("/demo/incident")
    def demo_incident() -> dict[str, Any]:
        demo_only()
        rec = actions.trigger_demo_incident(rt.store, rt.config)
        rt.signal_engine().demo_source.set_group("errors", "firing")
        triage_later(ctx, [rec.id])
        _refresher(ctx).refresh()
        return {"incident": actions.incident_view(rec)}

    @r.post("/demo/signal")
    def demo_signal(body: DemoSignalBody) -> dict[str, Any]:
        demo_only()
        try:
            rt.signal_engine().demo_source.set_group(body.group, "firing" if body.action == "fire" else None)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        _refresher(ctx).refresh()
        return {"ok": True}

    return r


def coverage(ctx: ToolContext) -> list[dict[str, Any]]:
    """Each group: built (it has checks), connected (checks returned data) and proven (lab run, with date)."""
    results = _current(ctx)[0]
    proofs = ctx.rt.store.proofs("detection")
    items = []
    for key, title in GROUPS:
        checks = [r for r in results if r.group == key]
        with_data = [r for r in checks if r.state in ("firing", "warning", "healthy")]
        if not checks:
            connected, detail = False, "not evaluated yet"
        elif ctx.demo:
            connected, detail = False, "demo data only (not a real connection)"
        elif with_data:
            connected = True
            detail = f"{len(with_data)} of {len(checks)} checks returned data"
        else:
            connected = False
            reasons = sorted({r.reason for r in checks})
            detail = reasons[0] if reasons else "no data"
        proof = proofs.get(key)
        items.append({"capability": title, "key": key, "built": True,
                      "built_detail": f"{len({r.check for r in checks})} checks" if checks else "checks defined",
                      "connected": connected, "connected_detail": detail,
                      "proven": proof is not None, "proven_at": proof["proven_at"] if proof else None,
                      "proven_detail": proof["environment"] if proof else "never proven in the lab"})
    return items


def start(ctx: ToolContext) -> None:
    ref = _refresher(ctx)
    if not ref.is_alive():
        ref.start()


def stop(ctx: ToolContext) -> None:
    for b in ctx.background:
        b.stop()


ATTENTION_STATES = ("firing", "warning", "unknown")


def overview(ctx: ToolContext) -> dict[str, Any]:
    """The console card: worst group state, what needs attention and the next action."""
    results, at, _ = _current(ctx)
    groups = summarize(results) if results else []
    active = ctx.rt.store.list_incidents(status="active", limit=500)
    unacked = [i for i in active if i.status == "open"]
    if not groups:
        state = "unknown"
    else:
        state = max(groups, key=lambda g: STATE_RANK[g.state]).state
    by_state: dict[str, list[str]] = {}
    for g in groups:
        by_state.setdefault(g.state, []).append(g.title)
    parts = [f"{', '.join(by_state[s])} {STATE_TEXT[s].lower()}" for s in ATTENTION_STATES if s in by_state]
    if unacked:
        parts.append(f"{len(unacked)} incident{'s' if len(unacked) != 1 else ''} not acknowledged")
    if not groups:
        parts.append("No evaluation yet")
    root = ctx.root or ""
    if unacked:
        first = unacked[0]
        nxt = {"text": f"Acknowledge {first.id}", "url": f"{root}/?incident={first.id}"}
    elif any(g.state in ATTENTION_STATES for g in groups):
        worst = max(groups, key=lambda g: STATE_RANK[g.state])
        nxt = {"text": f"Look at {worst.title}", "url": f"{root}/?tile={worst.group}"}
    else:
        nxt = {"text": "Watch the board", "url": f"{root}/"}
    attention = sum(1 for g in groups if g.state in ATTENTION_STATES) + len(unacked)
    return {"state": state, "state_text": STATE_TEXT[state], "attention": attention,
            "needs": "; ".join(parts) if parts else "Nothing needs attention", "next_action": nxt,
            "evaluated_at": at.isoformat() if at else None, "open_incidents": len(active)}


def progress(ctx: ToolContext, rec: Any) -> dict[str, str]:
    """Where an incident stands in Detection: done once someone acknowledged or resolved it."""
    if rec.status == "resolved":
        return {"state": "done", "text": f"Resolved by {rec.resolved_by or 'someone'}"}
    if rec.acknowledged_at:
        return {"state": "done", "text": f"Acknowledged by {rec.acknowledged_by or 'someone'}"}
    return {"state": "needs_attention", "text": "Not acknowledged yet"}
