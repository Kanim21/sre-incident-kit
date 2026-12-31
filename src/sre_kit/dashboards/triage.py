"""Triage: what is failing, where, since when, and what changed?

The page shows the latest saved evidence bundle of the selected incident as nine tiles
(Symptom, Onset, Scope, Changes, Dependencies, Load and capacity, Logs and traces, Past
incidents, Verdict). Every figure on them was computed in Python or PromQL when triage ran;
the page only lays them out. A run happens in a background thread, so a slow Prometheus or
LLM never blocks the page, and the page polls until it finishes.

Triage can start from an alert file (the same Alertmanager JSON the webhook takes), from an
incident Detection opened, or from just a service and a time. People can rule out a suspect,
add a finding or a change the kit didn't see, and rerun: inputs are appended, never edited.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sre_kit import incidents as actions
from sre_kit import triage_actions as tactions
from sre_kit.dashboards.base import ToolContext, check_id, tool_url
from sre_kit.models import ChangeKind, EvidenceBundle, utcnow
from sre_kit.signals import GROUPS
from sre_kit.stages.s1_detect import ingest_webhook

log = logging.getLogger("sre_kit.triage")

STATE_TEXT = {"ready": "Ready", "needs_attention": "Needs attention", "done": "Done", "unknown": "Unknown",
              "not_connected": "Not connected"}
#: the nine tiles, in board order
TILES = [("symptom", "Symptom"), ("onset", "Onset"), ("scope", "Scope"), ("changes", "Changes"),
         ("dependencies", "Dependencies"), ("load", "Load and capacity"), ("logs", "Logs and traces"),
         ("past", "Past incidents"), ("verdict", "Verdict")]
#: what each tile shows before triage has run
READY_TEXT = {
    "symptom": "Names what is failing from all nine signal groups",
    "onset": "Estimates when it started from the data",
    "scope": "Services, clusters, endpoints, versions and pods affected and not",
    "changes": "Ranked changes with the full score breakdown",
    "dependencies": "Checks the configured upstream and downstream services",
    "load": "Separates a traffic surge from a fault",
    "logs": "New error patterns against baseline, failed and slow traces",
    "past": "Similar earlier incidents and what fixed them",
    "verdict": "Likely change, no likely change, or not enough data",
}


class Runner:
    """Runs triage for one incident at a time per incident, off the request path."""

    def __init__(self, ctx: ToolContext) -> None:
        self.ctx = ctx
        self.lock = threading.Lock()
        self.running: dict[str, datetime] = {}
        self.errors: dict[str, str] = {}
        self.threads: list[threading.Thread] = []

    def start(self, incident_id: str, actor: str) -> bool:
        """Start a run; False when one is already running for this incident."""
        with self.lock:
            if incident_id in self.running:
                return False
            self.running[incident_id] = utcnow()
            self.errors.pop(incident_id, None)

        def work() -> None:
            try:
                self.ctx.rt.triage(incident_id, actor=actor)
            except Exception as exc:  # noqa: BLE001 - shown on the page; the incident keeps its last evidence
                self.errors[incident_id] = f"{type(exc).__name__}: {exc}"
                log.warning("triage of %s failed: %s", incident_id, exc)
            finally:
                with self.lock:
                    self.running.pop(incident_id, None)

        t = threading.Thread(target=work, name=f"triage-{incident_id}", daemon=True)
        self.threads = [x for x in self.threads if x.is_alive()] + [t]
        t.start()
        return True

    def wait(self, timeout: float = 30.0) -> None:
        """Wait for every run to finish (used on shutdown and in tests)."""
        for t in list(self.threads):
            t.join(timeout)

    def stop(self) -> None:
        self.wait(5.0)


def _runner(ctx: ToolContext) -> Runner:
    with ctx.lock:
        if not ctx.background:
            ctx.background.append(Runner(ctx))
        return ctx.background[0]


# --- tiles ------------------------------------------------------------------------------

def _tile(key: str, state: str, line: str, reason: str = "", data: Any = None) -> dict[str, Any]:
    return {"key": key, "title": dict(TILES)[key], "state": state, "state_text": STATE_TEXT[state],
            "line": line, "reason": reason, "data": data}


def _pct(v: float | None) -> str:
    return "no data" if v is None else f"{v:.1%}"


def _symptom(b: EvidenceBundle) -> dict[str, Any]:
    s = b.symptom
    if s is None:
        return _tile("symptom", "unknown", "Not recorded", "This evidence was saved before the Symptom tile existed. "
                     "Rerun triage.")
    fired = [g.title for g in s.groups if g.state == "fired"]
    unknown = [g.title for g in s.groups if g.state == "unknown"]
    data = s.model_dump(mode="json")
    if fired:
        line = f"Failing: {', '.join(fired)}"
        state = "done"
    elif unknown and len(unknown) == len(s.groups):
        line, state = "No group could be checked", "unknown"
    elif unknown:
        line, state = f"Nothing fired; {len(unknown)} group{'s' if len(unknown) != 1 else ''} unknown", "unknown"
    else:
        line, state = "Nothing is failing in the data", "needs_attention"
    return _tile("symptom", state, line, s.headline, data)


def _onset(b: EvidenceBundle) -> dict[str, Any]:
    o = b.onset
    if o is None:
        return _tile("onset", "unknown", f"Assumed {b.windows.incident_start:%H:%M}Z",
                     "Saved before onset estimation existed. Rerun triage.")
    when = f"{o.at:%Y-%m-%d %H:%M}Z, {o.minutes_before_alert:.0f} min before the alert"
    if o.method == "data":
        return _tile("onset", "done", f"From the data: {when}", o.detail, o.model_dump(mode="json"))
    return _tile("onset", "unknown", f"Assumed: {when}", o.detail, o.model_dump(mode="json"))


def _scope(b: EvidenceBundle) -> dict[str, Any]:
    dims = b.scope
    data = [d.model_dump(mode="json") for d in dims]
    if not dims:
        return _tile("scope", "unknown", "Not recorded", "Rerun triage to work out the scope.", data)
    known = [d for d in dims if d.state == "known"]
    if not known:
        state = "not_connected" if all(d.state == "not_connected" for d in dims) else "unknown"
        return _tile("scope", state, "Scope unknown", "; ".join(f"{d.dimension}: {d.reason}" for d in dims), data)
    parts = [f"{d.dimension} {', '.join(v.value for v in d.affected[:3]) or 'none'}"
             + (f" +{len(d.affected) - 3}" if len(d.affected) > 3 else "") for d in known]
    missing = [d.dimension for d in dims if d.state != "known"]
    reason = f"Unknown: {', '.join(missing)}" if missing else "Every dimension was checked"
    return _tile("scope", "done", "Affected: " + "; ".join(parts), reason, data)


def _changes(b: EvidenceBundle) -> dict[str, Any]:
    data = {"weights": b.weights, "candidates": [c.model_dump(mode="json") for c in b.candidates],
            "later": [c.model_dump(mode="json") for c in b.later_changes],
            "ruled_out": [r.model_dump(mode="json") for r in b.ruled_out],
            "window": b.windows.model_dump(mode="json")}
    if b.candidates:
        top = b.candidates[0]
        line = f"Top: {top.change.id} ({top.change.kind.value} on {top.change.service}), score {top.score:.2f}"
        extra = [f"{len(b.candidates)} ranked"]
        if b.later_changes:
            extra.append(f"{len(b.later_changes)} after onset (not causes)")
        if b.ruled_out:
            extra.append(f"{len(b.ruled_out)} ruled out")
        return _tile("changes", "done", line, ", ".join(extra), data)
    reason = "No change was recorded before the onset in the search window. If you know of one, add it."
    if b.later_changes:
        reason = f"Only {len(b.later_changes)} change(s) after the onset, which can't be the cause."
    return _tile("changes", "needs_attention", "No changes before the onset", reason, data)


def _dependencies(b: EvidenceBundle) -> dict[str, Any]:
    d = b.dependencies
    if d is None:
        return _tile("dependencies", "unknown", "Not recorded", "Rerun triage.")
    data = d.model_dump(mode="json")
    if d.conclusion == "here":
        return _tile("dependencies", "done", "The fault starts here", d.detail, data)
    if d.conclusion == "elsewhere":
        return _tile("dependencies", "needs_attention", "The fault may start elsewhere", d.detail, data)
    if d.conclusion == "not_configured":
        return _tile("dependencies", "not_connected", "No dependencies configured", d.detail, data)
    return _tile("dependencies", "unknown", "Can't tell where it starts", d.detail, data)


def _load(b: EvidenceBundle) -> dict[str, Any]:
    c = b.capacity
    if c is None:
        return _tile("load", "unknown", "Not recorded", "Rerun triage.")
    data = c.model_dump(mode="json")
    text = {"surge": "Traffic surge, not a fault", "fault": "A fault, not a traffic surge",
            "surge_and_fault": "A traffic surge and a fault", "neither": "No surge and no fault",
            "unknown": "Can't tell surge from fault"}[c.verdict]
    state = {"surge": "needs_attention", "surge_and_fault": "needs_attention", "fault": "done", "neither": "done",
             "unknown": "unknown"}[c.verdict]
    return _tile("load", state, text, c.detail, data)


def _logs(b: EvidenceBundle) -> dict[str, Any]:
    lg, tr = b.logs, b.traces
    data = {"logs": lg.model_dump(mode="json") if lg else None, "traces": tr.model_dump(mode="json") if tr else None}
    if lg is None and tr is None:
        return _tile("logs", "not_connected", "No logs or traces backend",
                     "Set logs and traces in the config (Loki and Tempo) to compare error patterns and find traces.",
                     data)
    bits = []
    if lg is None:
        bits.append("logs not connected")
    else:
        new = [p for p in lg.patterns if p.baseline_count == 0]
        bits.append(f"logs {lg.state}: {lg.total} error lines vs {lg.baseline_total} baseline, "
                    f"{len(new)} new pattern{'s' if len(new) != 1 else ''}" if lg.state != "unknown"
                    else f"logs unknown: {lg.reason}")
    if tr is None:
        bits.append("traces not connected")
    else:
        failed = sum(1 for t in tr.traces if t.kind == "error")
        slow = sum(1 for t in tr.traces if t.kind == "slow")
        bits.append(f"traces {tr.state}: {failed} failed, {slow} slow" if tr.state != "unknown"
                    else f"traces unknown: {tr.reason}")
    states = [x.state for x in (lg, tr) if x is not None]
    if "fired" in states:
        state, line = "done", "New errors found"
    elif "unknown" in states:
        state, line = "unknown", "Couldn't check all of them"
    else:
        state, line = "done", "No new error patterns"
    if state == "done" and (lg is None or tr is None):
        line += " (one backend not connected)"
    return _tile("logs", state, line, "; ".join(bits), data)


def _past(b: EvidenceBundle) -> dict[str, Any]:
    data = [p.model_dump(mode="json") for p in b.past_incidents]
    failed = [x for x in (b.verdict_detail.not_checked if b.verdict_detail else []) if x.startswith("past incidents")]
    if failed:
        return _tile("past", "unknown", "Lookup failed", failed[0], data)
    if not b.past_incidents:
        return _tile("past", "done", "No similar earlier incident", "Compared by service, failure class, fired "
                     "signal groups and change kind.", data)
    p = b.past_incidents[0]
    return _tile("past", "done", f"{len(data)} similar: {p.incident_id} ({p.similarity:.0%})", p.fix, data)


def _verdict(b: EvidenceBundle) -> dict[str, Any]:
    vd = b.verdict_detail
    data = {"verdict": b.verdict, "verdict_text": b.verdict_text, "likely_change_id": b.likely_change_id,
            "reasons": b.verdict_reasons, "detail": vd.model_dump(mode="json") if vd else None,
            "triage_error": b.triage_error,
            "summary": _summary(b)}
    if b.verdict == "likely_change":
        line = f"Likely change: {b.likely_change_id}"
        state = "done"
    elif b.verdict == "no_likely_change":
        line, state = "No likely change found", "needs_attention"
    else:
        line, state = "Not enough data", "unknown"
    reason = b.triage_error or (b.verdict_reasons[0] if b.verdict_reasons else "")
    return _tile("verdict", state, line, reason, data)


def _summary(b: EvidenceBundle) -> dict[str, Any] | None:
    """The explanation, labeled by who wrote it: the LLM or the built-in template."""
    a = b.analysis
    if a is None:
        return None
    llm = a.source == "llm"
    return {"label": "LLM" if llm else "Template", "model": a.model if llm else None,
            "text": a.confidence_rationale, "confidence": a.confidence, "notes": a.notes,
            "failure_class": a.failure_class.value, "culprit_change_id": a.culprit_change_id,
            "next_verification_command": a.next_verification_command}


BUILDERS = {"symptom": _symptom, "onset": _onset, "scope": _scope, "changes": _changes,
            "dependencies": _dependencies, "load": _load, "logs": _logs, "past": _past, "verdict": _verdict}


def tiles(bundle: EvidenceBundle | None, *, running: bool = False) -> list[dict[str, Any]]:
    """The nine tiles for one incident; each tile failing to build shows Unknown with the reason."""
    if bundle is None:
        line = "Running triage…" if running else "Not triaged yet: run triage"
        return [_tile(k, "ready", line, READY_TEXT[k]) for k, _ in TILES]
    out = []
    for key, _ in TILES:
        try:
            out.append(BUILDERS[key](bundle))
        except Exception as exc:  # noqa: BLE001 - one tile failing must not hide the others
            log.exception("tile %s failed", key)
            out.append(_tile(key, "unknown", "Couldn't show this tile", f"{type(exc).__name__}: {exc}"))
    return out


# --- request bodies ----------------------------------------------------------------------

class ActorBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor: str = Field(default="", max_length=64)


class RuleOutBody(ActorBody):
    change_id: str = Field(max_length=160)
    reason: str = Field(max_length=tactions.MAX_TEXT)
    rerun: bool = True


class RestoreBody(ActorBody):
    change_id: str = Field(max_length=160)
    rerun: bool = True


class FindingBody(ActorBody):
    text: str = Field(max_length=tactions.MAX_TEXT)
    stance: str = Field(default="context", max_length=16)
    change_id: str = Field(default="", max_length=160)
    rerun: bool = True


class ChangeBody(ActorBody):
    kind: str = Field(max_length=32)
    service: str = Field(max_length=63)
    at: str = Field(max_length=40)
    summary: str = Field(max_length=300)
    rerun: bool = True


class AlertBody(ActorBody):
    #: the Alertmanager webhook JSON, as in an alert file (size-limited by the server)
    alert: dict[str, Any]


class HostCheckBody(ActorBody):
    text: str = Field(max_length=512 * 1024)


class ServiceBody(ActorBody):
    service: str = Field(max_length=63)
    at: str = Field(max_length=40)
    severity: str = Field(default="ticket", max_length=16)


def _actor(body: ActorBody | None) -> str:
    return actions.actor_name(body.actor if body else None, "triage dashboard")


def routes(ctx: ToolContext) -> APIRouter:
    r = APIRouter(prefix="/api")
    rt = ctx.rt

    def view(rec, request: Request) -> dict[str, Any]:  # noqa: ANN001
        v = actions.incident_view(rec)
        v["running"] = rec.id in _runner(ctx).running
        v["triage_url"] = f"?incident={rec.id}"
        nxt = ctx.spec.next
        from sre_kit.dashboards.tools import is_built

        v["next_url"] = tool_url(ctx, request, nxt, incident=rec.id) if nxt and is_built(nxt) else None
        return v

    @r.get("/incidents")
    def list_incidents(request: Request) -> dict[str, Any]:
        active = rt.store.list_incidents(status="active", limit=200)
        recent = rt.store.list_incidents(status="resolved", limit=20)
        return {"active": [view(i, request) for i in active], "recent": [view(i, request) for i in recent],
                "services": sorted(rt.config.services), "kinds": [k.value for k in ChangeKind],
                "stances": list(tactions.STANCES)}

    @r.get("/triage/{incident_id}")
    def get_triage(incident_id: str, request: Request) -> dict[str, Any]:
        rec = rt.store.get_incident(check_id(incident_id))
        runner = _runner(ctx)
        started_at = runner.running.get(rec.id)  # one read: the run may finish meanwhile
        running = started_at is not None
        bundle = rt.store.latest_evidence(rec.id)
        history = rt.store.evidence_history(rec.id)
        inputs = [{"kind": i["kind"], "change_id": i["change_id"], "stance": i["stance"], "text": i["text"],
                   "author": i["author"], "at": i["created_at"].isoformat() if i["created_at"] else None} for i in rt.store.triage_inputs(rec.id)]
        return {"incident": view(rec, request), "running": running,
                "started_at": started_at.isoformat() if started_at else None,
                "run_error": runner.errors.get(rec.id),
                "evidence": None if bundle is None else {
                    "evidence_id": bundle.evidence_id, "generated_at": bundle.generated_at.isoformat(),
                    "verdict": bundle.verdict, "verdict_text": bundle.verdict_text,
                    "likely_change_id": bundle.likely_change_id, "triage_error": bundle.triage_error,
                    "summary": _summary(bundle), "windows": bundle.windows.model_dump(mode="json")},
                "runs": len(history), "tiles": tiles(bundle, running=running), "inputs": inputs,
                "groups": [{"group": k, "title": t} for k, t in GROUPS]}

    def rerun(incident_id: str, body: ActorBody, wanted: bool) -> bool:
        return _runner(ctx).start(incident_id, _actor(body)) if wanted else False

    def act(fn) -> None:  # noqa: ANN001
        try:
            fn()
        except actions.ActionError as exc:
            raise HTTPException(409, str(exc)) from None

    @r.post("/triage/{incident_id}/run")
    def run(incident_id: str, body: ActorBody | None = None) -> dict[str, Any]:
        rec = rt.store.get_incident(check_id(incident_id))
        started = _runner(ctx).start(rec.id, _actor(body))
        return {"started": started, "running": True,
                "note": None if started else "A run for this incident is already in progress"}

    @r.post("/triage/{incident_id}/rule-out")
    def rule_out(incident_id: str, body: RuleOutBody) -> dict[str, Any]:
        rec = rt.store.get_incident(check_id(incident_id))
        act(lambda: tactions.rule_out(rt.store, rec.id, body.change_id, body.reason, actor=_actor(body)))
        return {"ok": True, "rerun": rerun(rec.id, body, body.rerun)}

    @r.post("/triage/{incident_id}/restore")
    def restore(incident_id: str, body: RestoreBody) -> dict[str, Any]:
        rec = rt.store.get_incident(check_id(incident_id))
        act(lambda: tactions.restore(rt.store, rec.id, body.change_id.strip(), actor=_actor(body)))
        return {"ok": True, "rerun": rerun(rec.id, body, body.rerun)}

    @r.post("/triage/{incident_id}/finding")
    def finding(incident_id: str, body: FindingBody) -> dict[str, Any]:
        rec = rt.store.get_incident(check_id(incident_id))
        act(lambda: tactions.add_finding(rt.store, rec.id, body.text, actor=_actor(body), stance=body.stance,
                                         change_id=body.change_id or None))
        return {"ok": True, "rerun": rerun(rec.id, body, body.rerun)}

    @r.post("/triage/{incident_id}/change")
    def add_change(incident_id: str, body: ChangeBody) -> dict[str, Any]:
        rec = rt.store.get_incident(check_id(incident_id))
        out: dict[str, Any] = {}

        def do() -> None:
            ev = tactions.add_missing_change(rt.store, rt.changes(), rec.id, actor=_actor(body), kind=body.kind,
                                             service=body.service, at=tactions.parse_time(body.at),
                                             summary=body.summary)
            out["change_id"] = ev.id

        act(do)
        return {"ok": True, "change_id": out["change_id"], "rerun": rerun(rec.id, body, body.rerun)}

    @r.post("/start/alert")
    def start_alert(body: AlertBody) -> dict[str, Any]:
        """An alert file: saved through the webhook path (the alert text stays data), then triaged."""
        try:
            result = ingest_webhook(body.alert, rt.store, config=rt.config)
        except (ValidationError, ValueError) as exc:
            raise HTTPException(422, f"not an Alertmanager webhook payload: {str(exc)[:300]}") from None
        ids = [i.id for i in result.created] + [i for i in result.updated if i not in {c.id for c in result.created}]
        actor = _actor(body)
        rt.store.audit("triage.start_alert", "ok", actor=actor, created=len(result.created),
                       updated=len(result.updated))
        for inc_id in ids:
            rec = rt.store.get_incident(inc_id)
            if not rec.incident.unmapped:
                _runner(ctx).start(inc_id, actor)
        return {"incident_ids": ids, "created": [i.id for i in result.created], "skipped": result.skipped}

    @r.post("/start/service")
    def start_service(body: ServiceBody) -> dict[str, Any]:
        try:
            at = tactions.parse_time(body.at)
            rec = tactions.start_from_service(rt.store, rt.config, service=body.service, at=at, actor=_actor(body),
                                              severity=body.severity)
        except actions.ActionError as exc:
            raise HTTPException(422, str(exc)) from None
        _runner(ctx).start(rec.id, _actor(body))
        return {"incident": actions.incident_view(rec)}

    @r.post("/hostcheck")
    def host_check(body: HostCheckBody) -> dict[str, Any]:
        """The pasted host-check JSON: what looks abnormal and the next read-only command. Nothing is saved."""
        from sre_kit.practice import hostcheck as hc

        try:
            report = hc.parse(body.text)
        except hc.HostCheckError as exc:
            raise HTTPException(422, str(exc)) from None
        findings = hc.analyze(report)
        rt.store.audit("triage.host_check", "ok", actor=_actor(body), findings=len(findings))
        return {"host": report.host, "time": report.time, "kernel": report.kernel,
                "findings": [f.__dict__ for f in findings], "unknowns": hc.unknowns(report)}

    return r


# --- console hooks ---------------------------------------------------------------------------

#: what each tile needs to be connected to
CAPABILITIES = [
    ("symptom", "Symptom from all nine signal groups"), ("onset", "Onset from the data"),
    ("scope", "Scope by service, cluster, endpoint, version and pod"), ("changes", "Ranked changes with breakdown"),
    ("dependencies", "Upstream and downstream checks"), ("load", "Surge or fault"),
    ("logs", "Logs and traces against baseline"), ("past", "Past incidents and fixes"),
    ("verdict", "Verdict with evidence and a read-only confirm command"),
]


def _connected(ctx: ToolContext, key: str, sample: EvidenceBundle | None) -> tuple[bool, str]:
    rt = ctx.rt
    if ctx.demo:
        return False, "demo data only (not a real connection)"
    if key in ("past", "verdict", "changes"):
        if key == "changes":
            n = len(rt.changes().all())
            return (n > 0, f"{n} change events recorded" if n else "no change events recorded yet")
        return True, "uses the incident database"
    if key == "logs":
        have = [n for n, b in (("logs", rt.logs()), ("traces", rt.traces())) if b is not None]
        return (bool(have), f"{' and '.join(have)} configured" if have else "no logs or traces backend configured")
    if key == "dependencies":
        n = sum(1 for s in rt.config.services.values() if s.depends_on or s.called_by)
        if not n:
            return False, "no service has depends_on or called_by"
    if not rt.metrics_configured:
        return False, "Prometheus is not configured"
    if sample is None:
        return False, "configured; no triage has run yet"
    tile = BUILDERS[key](sample)
    if tile["state"] in ("unknown", "not_connected"):
        return False, f"last run: {tile['line']}"
    return True, f"last run {sample.generated_at:%Y-%m-%d %H:%M}Z returned data"


def coverage(ctx: ToolContext) -> list[dict[str, Any]]:
    proofs = ctx.rt.store.proofs("triage")
    latest = ctx.rt.store.list_incidents(limit=1)
    sample = ctx.rt.store.latest_evidence(latest[0].id) if latest else None
    items = []
    for key, title in CAPABILITIES:
        try:
            connected, detail = _connected(ctx, key, sample)
        except Exception as exc:  # noqa: BLE001 - one capability failing to report stays visible
            connected, detail = False, f"couldn't check: {type(exc).__name__}"
        proof = proofs.get(key)
        items.append({"capability": title, "key": key, "built": True, "built_detail": "tile and checks",
                      "connected": connected, "connected_detail": detail, "proven": proof is not None,
                      "proven_at": proof["proven_at"] if proof else None,
                      "proven_detail": proof["environment"] if proof else "never proven in the lab"})
    return items


def start(ctx: ToolContext) -> None:
    _runner(ctx)


def stop(ctx: ToolContext) -> None:
    for b in ctx.background:
        b.stop()


def overview(ctx: ToolContext) -> dict[str, Any]:
    """The console card: incidents waiting for triage or whose triage is incomplete."""
    active = ctx.rt.store.list_incidents(status="active", limit=500)
    running = _runner(ctx).running
    pending = [i for i in active if i.triage_status == "pending" and i.id not in running]
    incomplete = [i for i in active if i.triage_status == "incomplete"]
    root = ctx.root or ""
    parts = []
    if incomplete:
        parts.append(f"{len(incomplete)} with triage incomplete")
    if pending:
        parts.append(f"{len(pending)} not triaged yet")
    if running:
        parts.append(f"{len(running)} running")
    if incomplete:
        state, nxt = "needs_attention", {"text": f"Retry triage of {incomplete[0].id}",
                                         "url": f"{root}/?incident={incomplete[0].id}"}
    elif pending:
        state, nxt = "ready", {"text": f"Triage {pending[0].id}", "url": f"{root}/?incident={pending[0].id}"}
    elif active:
        state, nxt = "done", {"text": f"Review the verdict for {active[0].id}", "url": f"{root}/?incident={active[0].id}"}
    else:
        state, nxt = "ready", {"text": "Start triage from a service and time", "url": f"{root}/"}
    return {"state": state, "state_text": STATE_TEXT[state], "attention": len(incomplete) + len(pending),
            "needs": "; ".join(parts) if parts else ("Every open incident is triaged" if active else
                                                       "No open incidents"),
            "next_action": nxt, "open_incidents": len(active)}


def progress(ctx: ToolContext, rec: Any) -> dict[str, str]:
    """Where an incident stands in Triage."""
    if rec.id in _runner(ctx).running:
        return {"state": "ready", "text": "Triage running"}
    if rec.triage_status == "incomplete":
        return {"state": "needs_attention", "text": "Triage incomplete"}
    if rec.triage_status == "pending":
        return {"state": "ready", "text": "Not triaged yet"}
    bundle = ctx.rt.store.latest_evidence(rec.id)
    if bundle is None:
        return {"state": "ready", "text": "Not triaged yet"}
    if bundle.verdict == "not_enough_data":
        return {"state": "unknown", "text": "Not enough data"}
    text = f"Likely {bundle.likely_change_id}" if bundle.likely_change_id else bundle.verdict_text
    return {"state": "done", "text": text}
