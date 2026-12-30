"""Mitigation: how do we stop the harm safely?

Eight tiles for the selected incident:

* Options: ranked safest first;
* Safety checks;
* Preview;
* Approval;
* Execution;
* Recovery;
* Hand-off;
* Audit log.

The ranking, the checks and the recovery verdict are computed in Python
(:mod:`sre_kit.stages.s3_options`, :mod:`sre_kit.mitigation_flow`); the page lays
them out. The flow is preview, dry run, type the service name, execute, record. Each
step is a separate POST, protected like every dashboard request (Host, Origin, CSRF,
size limit). Execution is off unless the config turns it on. Demo mode only simulates.
This tool never sends a message and never closes an incident: the hand-off goes to the
incident timeline for the Response tool.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from sre_kit import incidents as actions
from sre_kit import mitigation_flow as mf
from sre_kit.dashboards.base import ToolContext, check_id, tool_url
from sre_kit.models import utcnow
from sre_kit.stages.s3_mitigate import execution_blockers
from sre_kit.stages.s3_options import Option

log = logging.getLogger("sre_kit.mitigation")

STATE_TEXT = {"ready": "Ready", "needs_attention": "Needs attention", "done": "Done", "unknown": "Unknown",
              "not_connected": "Not connected"}
TILES = [("options", "Options"), ("safety", "Safety checks"), ("preview", "Preview"), ("approval", "Approval"),
         ("execution", "Execution"), ("recovery", "Recovery"), ("handoff", "Hand-off"), ("audit", "Audit log")]
READY_TEXT = {
    "options": "Rollback, Git revert, scale, canary abort, flag off, failover and wait, safest first",
    "safety": "Target, history, auto-sync, migrations, replicas, other rollouts",
    "preview": "Exact command, context, current and target version, dry run",
    "approval": "Who, when and why; expires after five minutes, works once",
    "execution": "Progress, output and exit code",
    "recovery": "Watches the original signal: Recovered, Not recovered or Unknown",
    "handoff": "Action, result and recovery to the incident timeline",
    "audit": "Every preview, approval and execution, failures included",
}


def _flow(ctx: ToolContext) -> mf.Flow:
    with ctx.lock:
        if not ctx.background:
            ctx.background.append(mf.Flow(ctx.rt))
        return ctx.background[0]


def _tile(key: str, state: str, line: str, reason: str = "", data: Any = None) -> dict[str, Any]:
    return {"key": key, "title": dict(TILES)[key], "state": state, "state_text": STATE_TEXT[state],
            "line": line, "reason": reason, "data": data}


def _iso(ts: Any) -> str | None:
    return ts.isoformat() if ts is not None else None


# --- state of one incident ---------------------------------------------------------------------

def _runs(ctx: ToolContext, incident_id: str) -> list[dict[str, Any]]:
    limit = timedelta(seconds=ctx.rt.config.execution.command_timeout_seconds + 60)
    out = []
    for r in ctx.rt.store.runs(incident_id):
        state = r["state"]
        if state == "running" and utcnow() - r["started_at"] > limit:
            state = "interrupted"
        out.append({"id": r["id"], "option_id": r["option_id"], "command": r["command"], "state": state,
                    "started_at": _iso(r["started_at"]), "finished_at": _iso(r["finished_at"]),
                    "exit_code": r["exit_code"], "output": r["output"], "approval_id": r["approval_id"]})
    return out


def _watches(ctx: ToolContext, incident_id: str) -> list[dict[str, Any]]:
    out = []
    for w in ctx.rt.store.watches(incident_id):
        state, detail = w["state"], w["detail"]
        if state == "watching" and utcnow() > w["until_at"] + timedelta(seconds=60):
            state, detail = "Unknown", "the watch was interrupted (the tool stopped); watch again"
        out.append({"id": w["id"], "run_id": w["run_id"], "option_id": w["option_id"], "state": state,
                    "detail": detail, "started_at": _iso(w["started_at"]), "until": _iso(w["until_at"]),
                    "checked_at": _iso(w["checked_at"])})
    return out


def _approvals(ctx: ToolContext, incident_id: str) -> list[dict[str, Any]]:
    now = utcnow()
    out = []
    for a in ctx.rt.store.approvals(incident_id)[:10]:
        if a["void_reason"]:
            status = f"void: {a['void_reason']}"
        elif a["used_at"]:
            status = f"used {a['used_at']:%H:%M:%S}Z"
        elif now >= a["expires_at"]:
            status = "expired"
        else:
            status = "active"
        out.append({"id": a["id"], "option_id": a["option_key"], "command": a["command"], "approver": a["approver"],
                    "reason": a["reason"], "created_at": _iso(a["created_at"]), "expires_at": _iso(a["expires_at"]),
                    "status": status, "active": status == "active", "preview_id": a["preview_id"]})
    return out


def _option_view(o: Option) -> dict[str, Any]:
    d = o.model_dump()
    d["usable"], d["needs_ack"] = o.usable, o.needs_ack
    return d


def state(ctx: ToolContext, rec: Any, *, change_id: str | None, option_id: str | None) -> dict[str, Any]:
    rt = ctx.rt
    bundle, opts, error = None, [], None
    try:
        bundle, opts = mf.options_for(rt, rec.id, change_id)
    except mf.FlowError as exc:
        error = str(exc)
    except Exception as exc:  # noqa: BLE001 - a failing source leaves the tiles Unknown with the reason
        log.exception("options for %s failed", rec.id)
        error = f"couldn't build the options: {type(exc).__name__}: {exc}"
    runs, watches, approvals = _runs(ctx, rec.id), _watches(ctx, rec.id), _approvals(ctx, rec.id)
    recommended = next((o for o in opts if o.recommended), None)
    selected = next((o for o in opts if o.id == option_id), None) or recommended or (opts[0] if opts else None)
    latest_preview = None
    rows = rt.store.query("SELECT id FROM mitigation_previews WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1",
                          (rec.id,))
    if rows:
        latest_preview = rt.store.preview(rows[0]["id"])
    tried = {r["option_id"] for r in runs}
    last_watch = watches[0] if watches else None
    nxt = None
    if last_watch and last_watch["state"] == "Not recovered":
        nxt = next((o for o in opts if o.usable and o.id not in tried and o.key != "wait"), None)
    handoffs = [e for e in rt.store.timeline(rec.id) if e.kind == "handoff"]
    audit = [a for a in rt.store.audit_entries(rec.id, limit=300) if a.action.startswith("mitigation.")]
    drafts = [{"id": d["id"], "repo": d["repo"], "base": d["base"], "branch": d["branch"], "diff_hash": d["diff_hash"],
               "state": d["state"], "url": d["url"], "error": d["error"], "diff": d["data"].get("diff", ""),
               "files": [f["path"] for f in d["data"].get("files", [])], "message": d["data"].get("message", ""),
               "change_id": d["change_id"], "created_at": d["created_at"]} for d in rt.store.pr_drafts(rec.id)[:5]]
    ex = rt.config.execution
    data = {
        "bundle": bundle, "opts": opts, "error": error, "selected": selected, "recommended": recommended,
        "preview": latest_preview, "approvals": approvals, "runs": runs, "watches": watches, "next": nxt,
        "handoffs": handoffs, "audit": audit, "drafts": drafts,
    }
    return {
        "error": error,
        "evidence": None if bundle is None else {
            "verdict": bundle.verdict, "verdict_text": bundle.verdict_text, "likely_change_id": bundle.likely_change_id,
            "generated_at": bundle.generated_at.isoformat(),
            "changes": [{"id": c.change.id, "kind": c.change.kind.value, "service": c.change.service,
                         "score": c.score, "summary": c.change.diff_summary} for c in bundle.candidates]
            + [{"id": c.id, "kind": c.kind.value, "service": c.service, "score": None, "summary": c.diff_summary,
                "later": True} for c in bundle.later_changes]},
        "change_id": change_id or (bundle.likely_change_id if bundle else None),
        "options": [_option_view(o) for o in opts],
        "selected_option": selected.id if selected else None,
        "preview": latest_preview and {"id": latest_preview["id"], "created_at": latest_preview["created_at"],
                                       **latest_preview["data"]},
        "approvals": approvals, "runs": runs, "watches": watches, "drafts": drafts,
        "next_option": _option_view(nxt) if nxt else None,
        "handoff": {"current": mf.handoff_text(rt, rec.id),
                    "sent": [{"at": _iso(e.ts), "text": e.display_text, "by": e.author} for e in handoffs]},
        "audit": [{"id": a.id, "at": _iso(a.ts), "actor": a.actor, "action": a.action, "outcome": a.outcome,
                   "detail": a.detail} for a in audit],
        "execution": {"enabled": ex.enabled and not rt.demo, "demo": rt.demo, "kube_context": ex.kube_context,
                      "approval_ttl_seconds": ex.approval_ttl_seconds,
                      "recovery_seconds": _flow(ctx).window(),
                      "blockers": execution_blockers(rt.config, demo=rt.demo,
                                                     command=selected.command if selected else None)},
        "tiles": tiles(data, demo=rt.demo),
    }


# --- tiles -------------------------------------------------------------------------------------

def _t_options(d: dict[str, Any]) -> dict[str, Any]:
    if d["error"]:
        return _tile("options", "unknown", "No options yet", d["error"])
    rec = d["recommended"]
    usable = [o for o in d["opts"] if o.usable]
    if rec is None:
        return _tile("options", "needs_attention", f"{len(usable)} usable, none expected to help",
                     "No usable option is expected to stop the harm. Read the reasons, or wait and watch.")
    return _tile("options", "done", f"Recommended: {rec.title}", rec.recommend_reason or "")


def _t_safety(d: dict[str, Any]) -> dict[str, Any]:
    o = d["selected"]
    if d["error"]:
        return _tile("safety", "unknown", "Not checked", d["error"])
    if o is None or not o.checks:
        what = o.title if o else "this option"
        return _tile("safety", "ready", "No checks needed" if o and o.mode in ("copy", "watch", "draft_pr")
                     else "Pick an option the kit can run", f"{what} isn't run by the kit, so no cluster checks apply"
                     if o and o.mode != "execute" else "")
    failed = [c for c in o.checks if c.state == "fail"]
    unknown = [c for c in o.checks if c.state == "unknown"]
    warned = [c for c in o.checks if c.state == "warn"]
    if failed:
        return _tile("safety", "needs_attention", f"{len(failed)} failed for {o.title}", failed[0].detail)
    if unknown:
        return _tile("safety", "unknown", f"{len(unknown)} unknown for {o.title}", unknown[0].detail)
    if warned:
        return _tile("safety", "needs_attention", f"{len(warned)} warning{'s' if len(warned) > 1 else ''} for "
                     f"{o.title}", warned[0].detail)
    return _tile("safety", "done", f"All passed for {o.title}", "")


def _t_preview(d: dict[str, Any]) -> dict[str, Any]:
    p = d["preview"]
    if p is None:
        return _tile("preview", "ready", "No preview yet", "Preview an option the kit can run")
    pv, dry = p["data"]["preview"], p["data"].get("dry_run")
    if pv["dry_run_supported"]:
        if dry is None:
            return _tile("preview", "ready", "Previewed; dry run next", pv["command"])
        if not dry["ok"]:
            return _tile("preview", "needs_attention", "Dry run failed", (dry.get("output") or "")[:200])
        return _tile("preview", "done", "Previewed and dry run passed", pv["command"])
    return _tile("preview", "done", "Previewed (no dry run supported)", pv["command"])


def _t_approval(d: dict[str, Any], demo: bool) -> dict[str, Any]:
    aps = d["approvals"]
    if not aps:
        return _tile("approval", "ready", "Not approved", "Type the service name, say why, and approve")
    a = aps[0]
    if a["active"]:
        return _tile("approval", "done", f"Approved by {a['approver']}", f"Expires {a['expires_at'][11:19]}Z; works once"
                     + ("; demo only simulates" if demo else ""))
    if a["status"].startswith("used"):
        return _tile("approval", "done", f"Used: approved by {a['approver']}", a["status"])
    return _tile("approval", "needs_attention", f"Approval {a['status'].split(':')[0]}", a["status"])


def _t_execution(d: dict[str, Any], demo: bool) -> dict[str, Any]:
    runs = d["runs"]
    if not runs:
        return _tile("execution", "ready", "Nothing run yet", "Demo mode only simulates" if demo else "")
    r = runs[0]
    text = {"running": ("ready", "Running"), "done": ("done", f"Done, exit {r['exit_code']}"),
            "failed": ("needs_attention", f"Failed, exit {r['exit_code']}"),
            "simulated": ("done", "Simulated (demo: nothing ran)"), "manual": ("done", "Done by hand"),
            "interrupted": ("unknown", "Interrupted: outcome unknown")}
    st, line = text.get(r["state"], ("unknown", r["state"]))
    return _tile("execution", st, line, r["command"] or r["output"][:160])


def _t_recovery(d: dict[str, Any]) -> dict[str, Any]:
    w = d["watches"][0] if d["watches"] else None
    if w is None:
        return _tile("recovery", "ready", "Not watching", "Starts after an execution, a manual action or wait")
    if w["state"] == "watching":
        return _tile("recovery", "ready", f"Watching until {w['until'][11:19]}Z", w["detail"])
    st = {"Recovered": "done", "Not recovered": "needs_attention"}.get(w["state"], "unknown")
    reason = w["detail"]
    if d["next"] is not None:
        reason += f". Next option: {d['next'].title}"
    return _tile("recovery", st, w["state"], reason)


def _t_handoff(d: dict[str, Any]) -> dict[str, Any]:
    if d["handoffs"]:
        return _tile("handoff", "done", "On the incident timeline", d["handoffs"][-1].display_text[:200])
    if d["runs"]:
        return _tile("handoff", "ready", "Not sent yet", "Goes to the timeline when recovery is known")
    return _tile("handoff", "ready", "Nothing to hand off", "The Response tool shares it; this tool sends nothing")


def _t_audit(d: dict[str, Any]) -> dict[str, Any]:
    n = len(d["audit"])
    failures = [a for a in d["audit"] if a.outcome in ("error", "refused")]
    return _tile("audit", "done" if n else "ready", f"{n} entr{'y' if n == 1 else 'ies'}" +
                 (f", {len(failures)} refused or failed" if failures else ""), "Append-only")


BUILDERS = {"options": _t_options, "safety": _t_safety, "preview": _t_preview, "recovery": _t_recovery,
            "handoff": _t_handoff, "audit": _t_audit}


def tiles(d: dict[str, Any], *, demo: bool) -> list[dict[str, Any]]:
    out = []
    for key, _ in TILES:
        try:
            if key == "approval":
                t = _t_approval(d, demo)
            elif key == "execution":
                t = _t_execution(d, demo)
            else:
                t = BUILDERS[key](d)
        except Exception as exc:  # noqa: BLE001 - one broken tile stays visible as Unknown
            log.exception("mitigation tile %s failed", key)
            t = _tile(key, "unknown", "Couldn't build this tile", f"{type(exc).__name__}: {exc}")
        out.append(t)
    return out


# --- request bodies ------------------------------------------------------------------------------

class ActorBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor: str = Field(default="", max_length=64)


class OptionBody(ActorBody):
    option_id: str = Field(max_length=200)


class PreviewBody(ActorBody):
    preview_id: str = Field(max_length=40)


class ApproveBody(PreviewBody):
    service: str = Field(max_length=63)
    reason: str = Field(max_length=mf.MAX_REASON)
    accept_risks: bool = False


class ExecuteBody(ActorBody):
    approval_id: str = Field(max_length=40)


class ManualBody(OptionBody):
    note: str = Field(default="", max_length=mf.MAX_REASON)


class WatchBody(ActorBody):
    run_id: str = Field(max_length=40)


class OpenPrBody(ActorBody):
    draft_id: str = Field(max_length=40)
    repo: str = Field(max_length=201)
    branch: str = Field(max_length=120)
    diff_hash: str = Field(max_length=64)


def _actor(body: ActorBody | None) -> str:
    return actions.actor_name(body.actor if body else None, "mitigation dashboard")


def routes(ctx: ToolContext) -> APIRouter:
    r = APIRouter(prefix="/api")
    rt = ctx.rt

    def step(fn):  # noqa: ANN001, ANN202
        try:
            return fn()
        except mf.FlowError as exc:
            raise HTTPException(409, str(exc)) from None

    def incident(incident_id: str):  # noqa: ANN202
        return rt.store.get_incident(check_id(incident_id))

    @r.get("/incidents")
    def list_incidents(request: Request) -> dict[str, Any]:
        def view(rec) -> dict[str, Any]:  # noqa: ANN001
            v = actions.incident_view(rec)
            v["progress"] = progress(ctx, rec)
            return v

        return {"active": [view(i) for i in rt.store.list_incidents(status="active", limit=200)],
                "recent": [view(i) for i in rt.store.list_incidents(status="resolved", limit=20)]}

    @r.get("/mitigation/{incident_id}")
    def get_state(incident_id: str, request: Request, change: str | None = None,
                  option: str | None = None) -> dict[str, Any]:
        rec = incident(incident_id)
        if change is not None:
            check_id(change)
        v = actions.incident_view(rec)
        nxt = ctx.spec.next
        from sre_kit.dashboards.tools import is_built

        v["next_url"] = tool_url(ctx, request, nxt, incident=rec.id) if nxt and is_built(nxt) else None
        v["triage_url"] = tool_url(ctx, request, "triage", incident=rec.id)
        return {"incident": v, **state(ctx, rec, change_id=change, option_id=option)}

    @r.post("/mitigation/{incident_id}/preview")
    def do_preview(incident_id: str, body: OptionBody) -> dict[str, Any]:
        rec = incident(incident_id)
        return step(lambda: mf.make_preview(rt, rec.id, body.option_id, actor=_actor(body)))

    @r.post("/mitigation/{incident_id}/dry-run")
    def do_dry_run(incident_id: str, body: PreviewBody) -> dict[str, Any]:
        rec = incident(incident_id)
        return step(lambda: mf.dry_run(rt, rec.id, check_id(body.preview_id), actor=_actor(body)))

    @r.post("/mitigation/{incident_id}/approve")
    def do_approve(incident_id: str, body: ApproveBody) -> dict[str, Any]:
        rec = incident(incident_id)
        row = step(lambda: mf.approve(rt, rec.id, check_id(body.preview_id), typed_service=body.service,
                                      reason=body.reason, approver=body.actor, accept_risks=body.accept_risks))
        return {"id": row["id"], "expires_at": _iso(row["expires_at"]), "approver": row["approver"]}

    @r.post("/mitigation/{incident_id}/execute")
    def do_execute(incident_id: str, body: ExecuteBody) -> dict[str, Any]:
        rec = incident(incident_id)
        return step(lambda: _flow(ctx).execute(rec.id, check_id(body.approval_id), actor=_actor(body)))

    @r.post("/mitigation/{incident_id}/manual")
    def do_manual(incident_id: str, body: ManualBody) -> dict[str, Any]:
        rec = incident(incident_id)
        return step(lambda: _flow(ctx).manual(rec.id, body.option_id, actor=_actor(body), note=body.note))

    @r.post("/mitigation/{incident_id}/watch")
    def do_watch(incident_id: str, body: WatchBody) -> dict[str, Any]:
        rec = incident(incident_id)
        run = next((x for x in _runs(ctx, rec.id) if x["id"] == body.run_id), None)
        if run is None:
            raise HTTPException(409, "unknown run")
        if any(w["run_id"] == run["id"] and w["state"] == "watching" for w in _watches(ctx, rec.id)):
            raise HTTPException(409, "already watching this run")
        if run["state"] not in ("done", "simulated", "manual"):
            raise HTTPException(409, f"nothing to watch: the run is {run['state']}")
        return {"watch_id": _flow(ctx).watch(rec.id, run["id"], run["option_id"], actor=_actor(body))}

    @r.post("/mitigation/{incident_id}/handoff")
    def do_handoff(incident_id: str, body: ActorBody | None = None) -> dict[str, Any]:
        rec = incident(incident_id)
        return step(lambda: mf.handoff(rt, rec.id, actor=_actor(body)))

    @r.post("/mitigation/{incident_id}/pr/prepare")
    def do_prepare(incident_id: str, body: OptionBody) -> dict[str, Any]:
        rec = incident(incident_id)
        return step(lambda: mf.prepare_pr(rt, rec.id, body.option_id, actor=_actor(body)))

    @r.post("/mitigation/{incident_id}/pr/open")
    def do_open(incident_id: str, body: OpenPrBody) -> dict[str, Any]:
        rec = incident(incident_id)
        return step(lambda: mf.open_pr(rt, rec.id, check_id(body.draft_id), repo=body.repo, branch=body.branch,
                                       diff_hash=body.diff_hash, actor=_actor(body)))

    return r


# --- console hooks -----------------------------------------------------------------------------

CAPABILITIES = [
    ("options", "Ranked options with reason, risk and effect"), ("safety", "Safety checks against the cluster"),
    ("dry_run", "Preview and server dry run"), ("approval", "Single-use approval with expiry"),
    ("execution", "Execution with output and exit code"), ("recovery", "Recovery watch on the original signal"),
    ("handoff", "Hand-off to the incident timeline"), ("audit", "Append-only audit log"),
    ("draft_pr", "Git revert as a draft pull request"),
]


def _connected(ctx: ToolContext, key: str) -> tuple[bool, str]:
    rt = ctx.rt
    if ctx.demo:
        return False, "demo data only (not a real connection)"
    ex = rt.config.execution
    if key in ("approval", "handoff", "audit"):
        return True, "uses the incident database"
    if key == "options":
        n = len(rt.changes().all())
        return (n > 0, f"{n} change events recorded" if n else "no change events recorded yet")
    if key in ("safety", "dry_run"):
        parts = []
        if not ex.kube_context:
            return False, "execution.kube_context is not set"
        parts.append(f"kubectl context {ex.kube_context}")
        parts.append("Argo CD API configured" if rt.config.argocd.url else "Argo CD not configured")
        return True, ", ".join(parts)
    if key == "execution":
        blockers = execution_blockers(rt.config, demo=False, command="kubectl")
        return (not blockers, "execution enabled with a fixed context" if not blockers else "; ".join(blockers))
    if key == "recovery":
        return (rt.metrics_configured, "uses Prometheus" if rt.metrics_configured else "Prometheus is not configured")
    if key == "draft_pr":
        repos = [n for n, s in rt.config.services.items() if s.git_repo]
        if rt.github() is None:
            return False, "no GitHub token (SRE_KIT_GITHUB_TOKEN)"
        return (bool(repos), f"git_repo set for {', '.join(repos)}" if repos else "no service has git_repo")
    return False, "unknown capability"


def coverage(ctx: ToolContext) -> list[dict[str, Any]]:
    proofs = ctx.rt.store.proofs("mitigation")
    items = []
    for key, title in CAPABILITIES:
        try:
            connected, detail = _connected(ctx, key)
        except Exception as exc:  # noqa: BLE001
            connected, detail = False, f"couldn't check: {type(exc).__name__}"
        proof = proofs.get(key)
        items.append({"capability": title, "key": key, "built": True, "built_detail": "tile and checks",
                      "connected": connected, "connected_detail": detail, "proven": proof is not None,
                      "proven_at": proof["proven_at"] if proof else None,
                      "proven_detail": proof["environment"] if proof else "never proven in the lab"})
    return items


def start(ctx: ToolContext) -> None:
    _flow(ctx)


def stop(ctx: ToolContext) -> None:
    for b in ctx.background:
        b.stop()


def progress(ctx: ToolContext, rec: Any) -> dict[str, str]:
    """Where an incident stands in Mitigation."""
    watches = _watches(ctx, rec.id)
    runs = _runs(ctx, rec.id)
    if watches:
        w = watches[0]
        if w["state"] == "watching":
            return {"state": "ready", "text": "Watching recovery"}
        return {"state": {"Recovered": "done", "Not recovered": "needs_attention"}.get(w["state"], "unknown"),
                "text": w["state"]}
    if runs:
        r = runs[0]
        if r["state"] == "running":
            return {"state": "ready", "text": "Running"}
        if r["state"] in ("failed", "interrupted"):
            return {"state": "needs_attention" if r["state"] == "failed" else "unknown",
                    "text": "Execution failed" if r["state"] == "failed" else "Execution interrupted"}
    if ctx.rt.store.latest_evidence(rec.id) is None:
        return {"state": "ready", "text": "Waiting for triage"}
    return {"state": "ready", "text": "Choose an option"}


def overview(ctx: ToolContext) -> dict[str, Any]:
    active = ctx.rt.store.list_incidents(status="active", limit=500)
    states = [(i, progress(ctx, i)) for i in active]
    attention = [(i, p) for i, p in states if p["state"] in ("needs_attention", "unknown")]
    choose = [(i, p) for i, p in states if p["text"] == "Choose an option"]
    busy = [(i, p) for i, p in states if p["text"] in ("Watching recovery", "Running")]
    root = ctx.root or ""
    parts = []
    if attention:
        parts.append(f"{len(attention)} not recovered or unknown")
    if choose:
        parts.append(f"{len(choose)} waiting for a mitigation")
    if busy:
        parts.append(f"{len(busy)} running or watching recovery")
    if attention:
        i, p = attention[0]
        state_, nxt = "needs_attention", {"text": f"{p['text']}: {i.id}", "url": f"{root}/?incident={i.id}"}
    elif choose:
        i, _ = choose[0]
        state_, nxt = "ready", {"text": f"Choose a mitigation for {i.id}", "url": f"{root}/?incident={i.id}"}
    elif busy:
        i, p = busy[0]
        state_, nxt = "ready", {"text": f"{p['text']}: {i.id}", "url": f"{root}/?incident={i.id}"}
    elif active:
        state_, nxt = "done", {"text": f"Review {active[0].id}", "url": f"{root}/?incident={active[0].id}"}
    else:
        state_, nxt = "ready", None
    return {"state": state_, "state_text": STATE_TEXT[state_], "attention": len(attention) + len(choose),
            "needs": "; ".join(parts) if parts else ("Nothing waiting for a mitigation" if active else "No open incidents"),
            "next_action": nxt, "open_incidents": len(active)}
