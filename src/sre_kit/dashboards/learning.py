"""Learning: what happened, and what will we change?

Eight tiles for one postmortem (an incident, or one written by hand):

* Timeline;
* Impact;
* Contributing factors;
* What went well and what didn't;
* Action items;
* Decisions;
* Document;
* Trends.

Everything is computed in :mod:`sre_kit.learning`; this module serves it. Every change
is a POST behind the dashboard guard (Host, Origin, CSRF, size limit) and lands in the
audit log. Nothing here sends a message, files an issue, writes an ADR file or closes
an incident: issue and ADR drafts are text to copy or download.
"""

from __future__ import annotations

import logging
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from sre_kit import incidents as actions
from sre_kit import learning as lr
from sre_kit.dashboards.base import ToolContext, check_id, tool_url

log = logging.getLogger("sre_kit.learning")

STATE_TEXT = {"ready": "Ready", "needs_attention": "Needs attention", "done": "Done", "unknown": "Unknown",
              "not_connected": "Not connected"}
TILES = [("timeline", "Timeline"), ("impact", "Impact"), ("factors", "Contributing factors"),
         ("review", "What went well and what didn't"), ("actions", "Action items"), ("decisions", "Decisions"),
         ("document", "Document"), ("trends", "Trends")]


def _tile(key: str, state: str, line: str, reason: str = "") -> dict[str, Any]:
    return {"key": key, "title": dict(TILES)[key], "state": state, "state_text": STATE_TEXT[state],
            "line": line, "reason": reason}


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


# --- tiles ---------------------------------------------------------------------------------------

def _t_timeline(d: dict[str, Any]) -> dict[str, Any]:
    es = d["timeline"]
    visible = [e for e in es if not e["hidden"]]
    hidden, fixed = len(es) - len(visible), sum(1 for e in es if e["corrected"])
    extra = ", ".join(x for x in (f"{hidden} hidden" if hidden else "", f"{fixed} corrected" if fixed else "") if x)
    if not visible:
        return _tile("timeline", "needs_attention", "No entries", "Add what happened, with the time")
    a, b = visible[0]["ts"], visible[-1]["ts"]
    fmt = "%H:%M" if a.date() == b.date() else "%b %d %H:%M"
    span = f"{a.strftime(fmt)} to {b.strftime(fmt)} UTC"
    return _tile("timeline", "done", _plural(len(visible), "entry").replace("entrys", "entries"),
                 f"{span}" + (f"; {extra}" if extra else ""))


def _t_impact(d: dict[str, Any]) -> dict[str, Any]:
    imp = d["impact"]
    if d["bundle"] is None and not d["doc"].manual:
        return _tile("impact", "unknown", "Not triaged yet", "Triage measures the onset and the failed requests")
    if imp["missing"]:
        if imp["duration_minutes"] is not None:
            line = f"{round(imp['duration_minutes'])} min"
        elif imp["budget_percent"] is not None:
            line = f"{imp['budget_percent']:g}% of error budget used"
        elif imp["failed_requests"] is not None:
            line = f"{imp['failed_requests']:.0f} failed requests"
        else:
            line = "Nothing measured"
        return _tile("impact", "needs_attention", line, f"{lr.NEEDS}: " + "; ".join(imp["missing"][:3]))
    return _tile("impact", "done", f"{round(imp['duration_minutes'])} min, {imp['budget_percent']}% of budget",
                 "Measured, with your customer-impact description")


def _t_factors(d: dict[str, Any]) -> dict[str, Any]:
    fac = d["factors"]
    first = next((x["text"] for x in fac["items"] if not x["hidden"]), None)
    if fac["needs_more"]:
        return _tile("factors", "needs_attention", _plural(fac["visible"], "factor"),
                     f"{lr.NEEDS}: the evidence supports fewer than two" + (f". {first}" if first else ""))
    return _tile("factors", "done", _plural(fac["visible"], "factor"), first or "")


def _t_review(d: dict[str, Any]) -> dict[str, Any]:
    ww = d["review"]
    if ww["edited"]:
        n = len(ww["well"] or []) + len(ww["didnt"] or [])
        return _tile("review", "done", "Edited by you", f"{_plural(n, 'point')}" + (
            f", by {ww['edited_by']}" if ww["edited_by"] else ""))
    n = len(ww["suggested_well"]) + len(ww["suggested_didnt"])
    if not n:
        return _tile("review", "needs_attention", lr.NEEDS, "Nothing in the evidence to suggest from")
    return _tile("review", "ready", f"{_plural(n, 'suggestion')} to review", "Suggested from evidence; edit and save")


def _t_actions(d: dict[str, Any]) -> dict[str, Any]:
    av = d["actions"]
    items = av["items"]
    if av["overdue"]:
        return _tile("actions", "needs_attention", f"{av['overdue']} overdue",
                     f"{av['open']} open of {len(items)}")
    if not items:
        return _tile("actions", "needs_attention", "No action items yet",
                     f"{_plural(len(av['suggestions']), 'suggestion')} from this incident")
    gaps = sum(1 for a in items if a["status"] != "done" and (a["no_owner"] or a["no_due"]))
    if gaps:
        return _tile("actions", "needs_attention", f"{av['open']} open", f"{gaps} without an owner or a due date")
    if av["open"]:
        return _tile("actions", "ready", f"{av['open']} open", f"{len(items) - av['open']} done")
    return _tile("actions", "done", f"All {len(items)} done", "")


def _t_decisions(d: dict[str, Any]) -> dict[str, Any]:
    adrs = d["adrs"]
    if adrs:
        last = adrs[-1]
        return _tile("decisions", "done", f"ADR-{last['number']:04d} drafted", last["title"])
    return _tile("decisions", "ready", "No ADR drafted", f"Suggested: {d['adr_suggestion']['title']}")


def _t_document(d: dict[str, Any]) -> dict[str, Any]:
    vs = d["versions"]
    if not vs:
        return _tile("document", "ready", "Not generated yet", "Generate a draft from these tiles")
    v = vs[-1]
    edits = [x for x in vs if x["kind"] == "edited"]
    reason = f"{v['kind']} {v['created_at'][:16].replace('T', ' ')}Z"
    if edits and v["kind"] == "generated" and edits[-1]["version"] < v["version"]:
        reason += f"; your edit is kept as v{edits[-1]['version']}"
    if v["review_state"] == "approved":
        return _tile("document", "done", f"v{v['version']} approved", reason)
    return _tile("document", "ready", f"v{v['version']} {v['review_state']}", reason)


def _t_trends(d: dict[str, Any]) -> dict[str, Any]:
    t = d["trends"]
    if not t["enough"]:
        return _tile("trends", "unknown", "Too few incidents", f"{t['incidents']} recorded, {t['minimum']} needed "
                     "to draw a conclusion")
    m = t["metrics"]["recover"]
    line = f"Median recovery {m['median_minutes']} min" if m["median_minutes"] is not None else "Recovery not measured"
    reason = f"{_plural(len(t['repeats']), 'repeat cause')}, {t['open_actions']} open actions"
    return _tile("trends", "needs_attention" if t["repeats"] or t["overdue_actions"] else "done", line, reason)


BUILDERS = {"timeline": _t_timeline, "impact": _t_impact, "factors": _t_factors, "review": _t_review,
            "actions": _t_actions, "decisions": _t_decisions, "document": _t_document, "trends": _t_trends}


def tiles(d: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for key, _ in TILES:
        try:
            if key in d.get("errors", {}):
                raise RuntimeError(d["errors"][key])
            out.append(BUILDERS[key](d))
        except Exception as exc:  # noqa: BLE001 - one broken tile stays visible as Unknown
            log.exception("learning tile %s failed", key)
            out.append(_tile(key, "unknown", "Couldn't build this tile", f"{type(exc).__name__}: {exc}"))
    return out


# --- state ---------------------------------------------------------------------------------------

def _entry(e: dict[str, Any]) -> dict[str, Any]:
    return {"key": e["key"], "ts": e["ts"].isoformat(), "kind": e["kind"], "text": e["text"],
            "display": e["display"], "corrected": e["corrected"], "hidden": e["hidden"], "source": e["source"],
            "author": e["author"], "edited_by": e.get("edited_by")}


def state(ctx: ToolContext, doc: lr.Doc) -> dict[str, Any]:
    rt = ctx.rt
    f = lr.facts(rt, doc)
    d: dict[str, Any] = {"doc": doc, "bundle": f.bundle, "errors": {}}
    parts = {"timeline": lambda: lr.timeline(rt, f), "impact": lambda: lr.impact(rt, f), "factors": lambda: lr.factors(f),
             "review": lambda: lr.went_well(f), "actions": lambda: lr.action_view(f), "adrs": lambda: f.adrs,
             "adr_suggestion": lambda: lr.adr_suggestion(f), "versions": lambda: lr.versions(rt, doc),
             "trends": lambda: lr.trends(rt)}
    empty: dict[str, Any] = {"timeline": [], "impact": {"missing": []}, "factors": {"items": [], "visible": 0},
                             "review": {}, "actions": {"items": [], "suggestions": []}, "adrs": [],
                             "adr_suggestion": {"title": "", "context": "", "decision": "", "consequences": ""},
                             "versions": [], "trends": {}}
    for key, fn in parts.items():
        try:
            d[key] = fn()
        except Exception as exc:  # noqa: BLE001
            log.exception("learning %s failed", key)
            d[key] = empty[key]
            d["errors"]["decisions" if key in ("adrs", "adr_suggestion") else
                        "document" if key == "versions" else key] = f"{type(exc).__name__}: {exc}"
    floor, floor_note = lr.adr_floor(rt)
    latest = rt.store.postmortem_versions(doc.key)[-1] if d["versions"] else None
    actions_out = {**d["actions"], "items": [a | {"issue": lr.issue_draft(f, a)} for a in d["actions"]["items"]]}
    return {
        "doc": {"key": doc.key, "incident_id": doc.incident_id, "title": doc.title, "service": doc.service,
                "manual": doc.manual, "status": doc.status},
        "evidence": {"generated_at": f.bundle.generated_at.isoformat(), "verdict": f.bundle.verdict_text}
        if f.bundle else None,
        "timeline": [_entry(e) for e in d["timeline"]], "impact": d["impact"], "factors": d["factors"],
        "review": d["review"], "actions": actions_out,
        "adrs": [a | {"filename": lr.adr_filename(a)} for a in d["adrs"]], "adr_suggestion": d["adr_suggestion"],
        "adr_numbering": {"next_after": max(floor, max((a["number"] for a in rt.store.adr_drafts()), default=0)),
                          "note": floor_note},
        "versions": d["versions"],
        "latest": {"version": latest["version"], "kind": latest["kind"], "review_state": latest["review_state"],
                   "markdown": latest["markdown"]} if latest else None,
        "preview": _safe(lambda: lr.render(rt, f)),
        "trends": d["trends"], "tiles": tiles(d), "inputs": {k: v["value"] for k, v in f.inputs.items()},
    }


def _safe(fn) -> str | None:  # noqa: ANN001
    try:
        return fn()
    except Exception:  # noqa: BLE001
        log.exception("learning render failed")
        return None


# --- request bodies ------------------------------------------------------------------------------

class ActorBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor: str = Field(default="", max_length=64)


class ManualDocBody(ActorBody):
    title: str = Field(max_length=200)
    service: str = Field(default="", max_length=63)


class EntryBody(ActorBody):
    at: str = Field(max_length=40)
    text: str = Field(max_length=lr.MAX_TEXT)


class EntryEditBody(ActorBody):
    entry: str = Field(max_length=200)
    hidden: bool | None = None
    corrected: str | None = Field(default=None, max_length=lr.MAX_TEXT)


class InputBody(ActorBody):
    field: Literal["impact", "started_at", "ended_at", "factors_extra", "factors_hidden", "well", "didnt"]
    value: str | list[str] | None = None


class ActionBody(ActorBody):
    title: str = Field(default="", max_length=300)
    owner: str = Field(default="", max_length=64)
    due: str = Field(default="", max_length=10)
    suggestion: str | None = Field(default=None, max_length=200)


class ActionUpdateBody(ActorBody):
    owner: str | None = Field(default=None, max_length=64)
    due: str | None = Field(default=None, max_length=10)
    status: Literal["open", "in progress", "done"] | None = None


class AdrBody(ActorBody):
    title: str = Field(max_length=200)
    context: str = Field(default="", max_length=lr.MAX_TEXT)
    decision: str = Field(default="", max_length=lr.MAX_TEXT)
    consequences: str = Field(default="", max_length=lr.MAX_TEXT)


class GenerateBody(ActorBody):
    expect_version: int | None = Field(default=None, ge=0)


class SaveBody(ActorBody):
    markdown: str = Field(max_length=lr.MAX_DOC)
    expect_version: int = Field(ge=0)


class ReviewBody(ActorBody):
    version: int = Field(ge=1)
    state: Literal["draft", "in review", "approved"]


def _actor(body: ActorBody | None) -> str:
    return actions.actor_name(body.actor if body else None, "learning dashboard")


def _download(text: str, filename: str) -> Response:
    return Response(text, media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"})


def routes(ctx: ToolContext) -> APIRouter:
    r = APIRouter(prefix="/api")
    rt = ctx.rt

    def step(fn):  # noqa: ANN001, ANN202
        try:
            return fn()
        except lr.LearningError as exc:
            raise HTTPException(409, str(exc)) from None

    def doc(key: str) -> lr.Doc:
        return lr.resolve(rt, check_id(key))

    @r.get("/docs")
    def list_docs() -> dict[str, Any]:
        return lr.docs(rt)

    @r.get("/search")
    def do_search(q: str = "") -> dict[str, Any]:
        if len(q) > 200:
            raise HTTPException(422, "search text is too long")
        return {"query": q, "results": step(lambda: lr.search(rt, q))}

    @r.post("/manual")
    def new_manual(body: ManualDocBody) -> dict[str, Any]:
        return {"key": step(lambda: lr.create_manual(rt, body.title, service=body.service, actor=_actor(body)))}

    @r.get("/learning/{key}")
    def get_state(key: str, request: Request) -> dict[str, Any]:
        dd = doc(key)
        out = state(ctx, dd)
        links = {}
        if dd.incident_id:
            from sre_kit.dashboards.tools import is_built

            for tool in ("triage", "mitigation", "prevention", "response"):
                if is_built(tool):
                    links[tool] = tool_url(ctx, request, tool, incident=dd.incident_id)
        out["links"] = links
        nxt = ctx.spec.next
        from sre_kit.dashboards.tools import is_built as built

        out["next_url"] = tool_url(ctx, request, nxt, incident=dd.incident_id or "") if nxt and built(nxt) else None
        return out

    @r.get("/learning/{key}/export")
    def export(key: str, version: int | None = None) -> Response:
        dd = doc(key)
        row = step(lambda: lr.version_text(rt, dd, version))
        rt.store.audit("learning.export", "ok", incident_id=dd.incident_id, doc=dd.key, version=row["version"])
        return _download(row["markdown"], f"postmortem-{lr.slugify(dd.key)}-v{row['version']}.md")

    @r.get("/learning/{key}/adr/{number}")
    def export_adr(key: str, number: int) -> Response:
        dd = doc(key)
        row = next((a for a in rt.store.adr_drafts(dd.key) if a["number"] == number), None)
        if row is None:
            raise HTTPException(404, "unknown ADR draft")
        return _download(row["markdown"], lr.adr_filename(row))

    @r.get("/learning/{key}/version/{version}")
    def get_version(key: str, version: int) -> dict[str, Any]:
        dd = doc(key)
        row = step(lambda: lr.version_text(rt, dd, version))
        return {"version": row["version"], "kind": row["kind"], "review_state": row["review_state"],
                "author": row["author"], "created_at": row["created_at"], "markdown": row["markdown"]}

    @r.post("/learning/{key}/timeline")
    def add_entry(key: str, body: EntryBody) -> dict[str, Any]:
        dd = doc(key)
        return {"id": step(lambda: lr.add_entry(rt, dd, at=body.at, text=body.text, actor=_actor(body)))}

    @r.post("/learning/{key}/timeline/edit")
    def edit_entry(key: str, body: EntryEditBody) -> dict[str, Any]:
        dd = doc(key)
        step(lambda: lr.edit_entry(rt, lr.facts(rt, dd), key=body.entry, hidden=body.hidden, corrected=body.corrected,
                                   actor=_actor(body)))
        return {"ok": True}

    @r.post("/learning/{key}/input")
    def set_input(key: str, body: InputBody) -> dict[str, Any]:
        dd = doc(key)
        step(lambda: lr.set_input(rt, lr.facts(rt, dd), body.field, body.value, actor=_actor(body)))
        return {"ok": True}

    @r.post("/learning/{key}/actions")
    def add_action(key: str, body: ActionBody) -> dict[str, Any]:
        dd = doc(key)
        return {"id": step(lambda: lr.add_action(rt, lr.facts(rt, dd), title=body.title, owner=body.owner,
                                                 due=body.due, suggestion=body.suggestion, actor=_actor(body)))}

    @r.post("/learning/{key}/actions/{item_id}")
    def update_action(key: str, item_id: int, body: ActionUpdateBody) -> dict[str, Any]:
        dd = doc(key)
        step(lambda: lr.update_action(rt, lr.facts(rt, dd), item_id, owner=body.owner, due=body.due,
                                      status=body.status, actor=_actor(body)))
        return {"ok": True}

    @r.post("/learning/{key}/adr")
    def add_adr(key: str, body: AdrBody) -> dict[str, Any]:
        dd = doc(key)
        return {"number": step(lambda: lr.add_adr(rt, lr.facts(rt, dd), title=body.title, context=body.context,
                                                  decision=body.decision, consequences=body.consequences,
                                                  actor=_actor(body)))}

    @r.post("/learning/{key}/generate")
    def generate(key: str, body: GenerateBody) -> dict[str, Any]:
        dd = doc(key)
        return {"version": step(lambda: lr.generate(rt, lr.facts(rt, dd), actor=_actor(body),
                                                    expect_version=body.expect_version))}

    @r.post("/learning/{key}/save")
    def save(key: str, body: SaveBody) -> dict[str, Any]:
        dd = doc(key)
        return {"version": step(lambda: lr.save_edit(rt, lr.facts(rt, dd), body.markdown, actor=_actor(body),
                                                     expect_version=body.expect_version))}

    @r.post("/learning/{key}/review")
    def review(key: str, body: ReviewBody) -> dict[str, Any]:
        dd = doc(key)
        step(lambda: lr.set_review(rt, dd, body.version, body.state, actor=_actor(body)))
        return {"ok": True}

    return r


# --- console hooks -----------------------------------------------------------------------------

CAPABILITIES = [
    ("timeline", "Merged timeline with add, correct and hide"), ("impact", "Measured impact and error budget"),
    ("factors", "Contributing factors linked to evidence"), ("review", "What went well and what didn't"),
    ("actions", "Action items with owner, due date and overdue warnings"), ("decisions", "Numbered ADR drafts"),
    ("document", "Versioned document with review state and Markdown export"), ("trends", "Trends across incidents"),
    ("search", "Search every postmortem"),
]


def _connected(ctx: ToolContext, key: str) -> tuple[bool, str]:
    rt = ctx.rt
    if ctx.demo:
        return False, "demo data only (not a real connection)"
    if key == "impact":
        return (rt.metrics_configured, "measured by triage from Prometheus" if rt.metrics_configured
                else "Prometheus is not configured, so impact is yours to enter")
    if key == "factors":
        n = len(rt.changes().all())
        return (n > 0, f"triage evidence and {n} change events" if n else "no change events recorded yet")
    if key == "decisions":
        floor, note = lr.adr_floor(rt)
        return (bool(rt.config.learning.adr_dir) and floor >= 0, note)
    if key == "trends":
        n = len(rt.store.list_incidents(limit=1000))
        minimum = rt.config.learning.min_trend_incidents
        return (n >= minimum, f"{n} incidents recorded ({minimum} needed for a conclusion)")
    return True, "uses the incident database"


def coverage(ctx: ToolContext) -> list[dict[str, Any]]:
    proofs = ctx.rt.store.proofs("learning")
    items = []
    for key, title in CAPABILITIES:
        try:
            connected, detail = _connected(ctx, key)
        except Exception as exc:  # noqa: BLE001
            connected, detail = False, f"couldn't check: {type(exc).__name__}"
        proof = proofs.get(key)
        items.append({"capability": title, "key": key, "built": True, "built_detail": "tile and API",
                      "connected": connected, "connected_detail": detail, "proven": proof is not None,
                      "proven_at": proof["proven_at"] if proof else None,
                      "proven_detail": proof["environment"] if proof else "never proven in the lab"})
    return items


def progress(ctx: ToolContext, rec: Any) -> dict[str, str]:
    """Where an incident stands in Learning."""
    store = ctx.rt.store
    items = store.action_items(rec.id)
    today = lr.utcnow().date()
    overdue = [a for a in items if a["due"] and a["status"] != "done" and lr.date.fromisoformat(a["due"]) < today]
    if overdue:
        return {"state": "needs_attention", "text": f"{len(overdue)} overdue action{'s' if len(overdue) > 1 else ''}"}
    vs = store.postmortem_versions(rec.id)
    if not vs:
        if store.latest_evidence(rec.id) is None:
            return {"state": "ready", "text": "Waiting for triage"}
        return {"state": "ready", "text": "No postmortem yet"}
    v = vs[-1]
    if v["review_state"] == "approved":
        return {"state": "done", "text": f"Postmortem v{v['version']} approved"}
    return {"state": "ready", "text": f"Postmortem v{v['version']} {v['review_state']}"}


def overview(ctx: ToolContext) -> dict[str, Any]:
    store = ctx.rt.store
    root = ctx.root or ""
    recent = store.list_incidents(limit=200)
    states = [(i, progress(ctx, i)) for i in recent]
    overdue = [(i, p) for i, p in states if p["state"] == "needs_attention"]
    missing = [(i, p) for i, p in states if p["text"] == "No postmortem yet" and i.status == "resolved"]
    in_review = [(i, p) for i, p in states if p["text"].endswith("in review")]
    parts = []
    if overdue:
        parts.append(f"{len(overdue)} with overdue actions")
    if missing:
        parts.append(f"{len(missing)} resolved without a postmortem")
    if in_review:
        parts.append(f"{len(in_review)} in review")
    if overdue:
        i, p = overdue[0]
        st, nxt = "needs_attention", {"text": f"{p['text']}: {i.id}", "url": f"{root}/?doc={i.id}&tile=actions"}
    elif missing:
        i, _ = missing[0]
        st, nxt = "ready", {"text": f"Write the postmortem for {i.id}", "url": f"{root}/?doc={i.id}"}
    elif in_review:
        i, _ = in_review[0]
        st, nxt = "ready", {"text": f"Review the postmortem for {i.id}", "url": f"{root}/?doc={i.id}&tile=document"}
    else:
        st, nxt = ("done" if recent else "ready"), None
    return {"state": st, "state_text": STATE_TEXT[st], "attention": len(overdue) + len(missing),
            "needs": "; ".join(parts) if parts else ("Nothing waiting for a postmortem" if recent else "No incidents yet"),
            "next_action": nxt, "open_incidents": len([i for i in recent if i.status != "resolved"])}
