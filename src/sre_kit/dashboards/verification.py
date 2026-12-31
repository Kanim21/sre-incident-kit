"""Verification: would we really catch and fix it next time?

Ten tiles:

* Logic replay, Must not blame, Tool failures, Past incidents: replays run in this process
  (background thread, one at a time) on recorded or synthetic inputs;
* Live detection and Recovery: results of ``sre-kit lab prove`` / ``sre-kit lab recover``,
  which a person runs against the kit's own kind cluster. This dashboard never runs them;
* Alert path: one labeled test alert through the configured Alertmanager, after the
  typed confirmation ``send test alert`` (simulated in demo mode);
* Drills: timed practice for a person; the answer stays hidden until it is scored;
* Practice targets: ``sre-kit practice run`` results grouped by target, misses as plain as passes;
* Scorecard: every run with pass, fail and time, compared with the previous run.

Every row says whether it came from a replay or from the live lab, and a replay pass is
always shown with the reminder that it proves the logic, not that a real system would
survive. Every change is a POST behind the dashboard guard and lands in the audit log.
"""

from __future__ import annotations

import hashlib
import logging
import random
import secrets
import threading
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from sre_kit import incidents as actions
from sre_kit import verification as vf
from sre_kit.dashboards.base import ToolContext, check_id, tool_url
from sre_kit.models import utcnow

log = logging.getLogger("sre_kit.verification")

STATE_TEXT = {"ready": "Ready", "needs_attention": "Needs attention", "done": "Done", "unknown": "Unknown",
              "not_connected": "Not connected"}
TILES = [("replay", "Logic replay"), ("must-not-blame", "Must not blame"), ("tool-failures", "Tool failures"),
         ("live-detection", "Live detection"), ("recovery", "Recovery"), ("alert-path", "Alert path"),
         ("past", "Past incidents"), ("drills", "Drills"), ("practice", "Practice targets"), ("scorecard", "Scorecard")]
REPLAY_TILES = ("replay", "must-not-blame", "tool-failures", "past")
LAB_TILES = {"live-detection": ("sre-kit lab prove", "break each signal and time how long Detection takes to fire"),
             "recovery": ("sre-kit lab recover errors", "break a signal with a bad rollout, run Stage 3's rollback "
                                                         "after you confirm it, and prove the service recovered")}
HIDDEN = "hidden while a drill on this scenario is open"
#: past incidents replay recorded data, not synthetic data: say so
PAST_SOURCE = vf.mode_text("replay", "past", {})


def _tile(key: str, state: str, line: str, reason: str = "", source: str = "") -> dict[str, Any]:
    return {"key": key, "title": dict(TILES)[key], "state": state, "state_text": STATE_TEXT[state],
            "line": line, "reason": reason, "source": source}


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


# --- background runners -----------------------------------------------------------------------------

class SuiteRunner:
    """Runs replay suites one batch at a time in a background thread and keeps the last batch."""

    def __init__(self, rt: Any) -> None:
        self.rt = rt
        self.lock = threading.Lock()
        self.running = False
        self.started_at: str | None = None
        self.suites: list[str] = []
        self.last: dict[str, Any] | None = None
        self.error: str | None = None
        self._thread: threading.Thread | None = None

    def start(self, suites: list[str], actor: str | None) -> bool:
        with self.lock:
            if self.running:
                return False
            self.running, self.error, self.suites = True, None, suites
            self.started_at = utcnow().isoformat()
        self._thread = threading.Thread(target=self._run, args=(suites, actor), name="verification-run", daemon=True)
        self._thread.start()
        return True

    def _run(self, suites: list[str], actor: str | None) -> None:
        try:
            batch = vf.run_suites(self.rt.store, suites, actor=actor, label="ui")
            with self.lock:
                self.last = batch
        except Exception as exc:  # noqa: BLE001 - shown as Unknown with the reason
            log.exception("verification run failed")
            with self.lock:
                self.error = f"{type(exc).__name__}: {exc}"
        finally:
            with self.lock:
                self.running = False

    def wait(self, timeout: float = 60) -> None:
        if self._thread is not None:
            self._thread.join(timeout)

    def stop(self) -> None:
        self.wait(10)


def _get(ctx: ToolContext, cls: type, *args: Any) -> Any:
    with ctx.lock:
        for b in ctx.background:
            if isinstance(b, cls):
                return b
        obj = cls(*args)
        ctx.background.append(obj)
        return obj


def runner(ctx: ToolContext) -> SuiteRunner:
    return _get(ctx, SuiteRunner, ctx.rt)


def alert_runner(ctx: ToolContext) -> vf.AlertPathRunner:
    return _get(ctx, vf.AlertPathRunner)


# --- state ---------------------------------------------------------------------------------------------

_ALIAS_SALT = secrets.token_hex(8)


def _alias(key: str) -> str:
    """An opaque stand-in for a hidden case's key: scenario keys can name the answer."""
    return "hidden-" + hashlib.sha256((_ALIAS_SALT + key).encode()).hexdigest()[:8]


def _redact(rows: list[dict[str, Any]], hidden: set[str]) -> list[dict[str, Any]]:
    out = []
    for r in rows:
        if r["scenario"] in hidden:
            r = {**r, "scenario": _alias(r["scenario"]), "detail": HIDDEN, "data": {},
                 "title": "(drill in progress)", "hidden": True}
        else:
            r = {**r, "data": {k: v for k, v in r["data"].items() if k in ("checks", "commands", "incident_id",
                                                                            "fired_with", "signal", "test_id")}}
        out.append(r)
    return out


def _replay_tile(key: str, rows: list[dict[str, Any]], run: SuiteRunner, extra: str = "") -> dict[str, Any]:
    src = PAST_SOURCE if key == "past" else vf.MODE_TEXT["replay"]
    if not rows:
        if run.running and key in run.suites:
            return _tile(key, "unknown", "Running now…", "first results in a few seconds", src)
        if run.error:
            return _tile(key, "unknown", "Couldn't run", run.error, src)
        return _tile(key, "unknown", "Not run yet", extra or "Run it from the tile", src)
    failed = [r for r in rows if not r["passed"]]
    reg = [r for r in rows if r["regression"]]
    newest = max(r["ts"] for r in rows)
    line = f"{len(rows) - len(failed)} of {len(rows)} passed" + (f", {len(reg)} regressed" if reg else "")
    reason = (("Failing: " + ", ".join(r["title"] for r in failed[:3])) if failed else
              f"{vf.CAVEAT} Last run {newest[:16].replace('T', ' ')} UTC.")
    return _tile(key, "needs_attention" if failed or reg else "done", line, reason, src)


def _lab_tile(ctx: ToolContext, key: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    cmd, what = LAB_TILES[key]
    src = vf.MODE_TEXT["lab"]
    if not rows:
        if ctx.demo:
            return _tile(key, "not_connected", "Not run (demo)", "Demo mode never touches a cluster. In the lab, run "
                         f"`{cmd}` yourself: it would {what}.", src)
        return _tile(key, "not_connected", "Never run in the lab",
                     f"Only in the kind cluster sre-kit-lab: run `sre-kit lab up`, then `{cmd}` to {what}.", src)
    failed = [r for r in rows if not r["passed"]]
    times = [r["duration_ms"] / 1000 for r in rows if r["passed"]]
    line = f"{len(rows) - len(failed)} of {_plural(len(rows), 'signal')} " + ("detected" if key == "live-detection"
                                                                               else "recovered")
    if times:
        line += f", {min(times):.0f}–{max(times):.0f} s" if len(times) > 1 else f", {times[0]:.0f} s"
    newest = max(r["ts"] for r in rows)
    reason = ("Failing: " + "; ".join(f"{r['data'].get('signal', r['scenario'])}: {r['detail']}" for r in failed[:2])
              if failed else f"Last run {newest[:16].replace('T', ' ')} UTC in sre-kit-lab")
    return _tile(key, "needs_attention" if failed else "done", line, reason, src)


def _alert_tile(ctx: ToolContext, rows: list[dict[str, Any]], ar: vf.AlertPathRunner) -> dict[str, Any]:
    cfg = ctx.rt.config.verification
    src = "Simulated (demo)" if ctx.demo else vf.MODE_TEXT["live"]
    if ar.running:
        return _tile("alert-path", "unknown", "Waiting for the test alert…", "sent; polling for the incident", src)
    if not ctx.demo and not cfg.alertmanager.url:
        return _tile("alert-path", "not_connected", "No Alertmanager", "Set verification.alertmanager.url, then "
                     "send a labeled test alert from here", src)
    if ar.error:
        return _tile("alert-path", "needs_attention", "Couldn't run", ar.error, src)
    if not rows:
        return _tile("alert-path", "ready", "Not tested yet", "Send one labeled test alert and confirm it becomes an "
                     "incident" + (" (simulated: nothing is sent in demo mode)" if ctx.demo else ""), src)
    r = rows[0]
    return _tile("alert-path", "done" if r["passed"] else "needs_attention",
                 ("Passed" if r["passed"] else "Failed") + f" {r['ts'][:16].replace('T', ' ')} UTC",
                 r["detail"], r["mode_text"])


def practice_summary(store: Any) -> dict[str, Any]:
    """Practice runs grouped by target, each compared with the previous run of the same fault there."""
    from sre_kit.practice.targets import BUILD_ORDER, TARGETS

    runs = list(reversed(store.practice_runs(1000)))  # oldest first, to compare with the previous one
    prev: dict[tuple[str, str, Any], dict[str, Any]] = {}
    rows: list[dict[str, Any]] = []
    for r in runs:
        k = (r["target"], r["fault"], r["with_change"])
        p = prev.get(k)
        change = None if p is None else ("better" if r["passed"] and not p["passed"] else
                                         "worse" if p["passed"] and not r["passed"] else "same")
        rows.append({"id": r["id"], "ts": r["ts"], "target": r["target"], "version": r["version"], "fault": r["fault"],
                     "blind": r["blind"], "with_change": r["with_change"], "detected_after_s": r["detected_after_s"],
                     "triage_said": r["triage_said"], "true_cause": r["true_cause"], "recovered": r["recovered"],
                     "passed": r["passed"], "reasons": r["data"].get("reasons") or [], "vs_previous": change,
                     "previous_version": p["version"] if p else None})
        prev[k] = r
    rows.reverse()
    groups = []
    for name in BUILD_ORDER:
        t = TARGETS[name]
        mine = [r for r in rows if r["target"] == name]
        groups.append({"target": name, "where": t.where, "tools": t.tool_text(), "impractical": t.impractical,
                       "runs": mine[:100], "passed": sum(r["passed"] for r in mine),
                       "missed": sum(not r["passed"] for r in mine),
                       "better": sum(r["vs_previous"] == "better" for r in mine),
                       "worse": sum(r["vs_previous"] == "worse" for r in mine)})
    return {"groups": groups, "total": len(rows)}


def _practice_tile(ctx: ToolContext, summary: dict[str, Any]) -> dict[str, Any]:
    src = "Practice targets (sre-kit practice run)"
    if not summary["total"]:
        if ctx.demo:
            return _tile("practice", "not_connected", "Not run (demo)", "Demo mode never touches a cluster or host. "
                         "Run `sre-kit practice list`, then `check` and `run` a target", src)
        return _tile("practice", "ready", "No practice runs yet", "Run `sre-kit practice list`, then `check` and "
                     "`run` a target", src)
    tried = [g for g in summary["groups"] if g["runs"]]
    passed = sum(g["passed"] for g in tried)
    missed = sum(g["missed"] for g in tried)
    worse = sum(g["worse"] for g in tried)
    line = f"{_plural(len(tried), 'target')}: {passed} passed, {missed} missed"
    reason = (f"{worse} got worse since the previous run of the same fault. " if worse else "") + \
        "; ".join(f"{g['target']} {g['passed']}/{g['passed'] + g['missed']}" for g in tried)
    return _tile("practice", "needs_attention" if missed or worse else "done", line, reason, src)


def _drill_choices(store: Any) -> list[dict[str, str]]:
    """Scenario choices that don't give the answer away (no titles, no keys)."""
    return [{"value": str(i), "label": f"Scenario {i + 1} ({s.service})"}
            for i, s in enumerate(vf.drill_scenarios(store))]


def _past_candidates(ctx: ToolContext, saved: set[str]) -> tuple[list[dict[str, Any]], str | None]:
    store = ctx.rt.store
    out = []
    try:
        for rec in store.list_incidents(limit=100):
            if rec.id in saved:
                continue
            b = store.latest_evidence(rec.id)
            if b is None or b.triage_error:
                continue
            changes = [c.change for c in b.candidates] + list(b.later_changes)
            out.append({"id": rec.id, "title": f"{rec.incident.service}: {rec.incident.alertname}",
                        "status": rec.status, "likely": b.likely_change_id,
                        "changes": [{"id": c.id, "text": f"{c.id} ({c.source}, {c.service}): {c.diff_summary}"[:200]}
                                    for c in changes]})
            if len(out) >= 40:
                break
        return out, None
    except Exception as exc:  # noqa: BLE001 - shown on the tile
        return out, f"{type(exc).__name__}: {exc}"


def tiles(ctx: ToolContext, request: Request | None = None) -> dict[str, Any]:
    rt = ctx.rt
    store = rt.store
    run, ar = runner(ctx), alert_runner(ctx)
    hidden = vf.hidden_cases(store)
    score = vf.scorecard(store)
    runs = _redact(score["runs"], hidden)
    latest = {cat: [r for r in vf.latest_by_case({"runs": runs}, {cat})] for cat in
              ("replay", "must-not-blame", "tool-failures", "past", "live-detection", "recovery", "alert-path")}
    saved = store.verify_scenarios()
    out: list[dict[str, Any]] = []
    for key in ("replay", "must-not-blame", "tool-failures"):
        out.append(_replay_tile(key, [r for r in latest[key] if r["mode"] == "replay"], run))
    out.append(_lab_tile(ctx, "live-detection", [r for r in latest["live-detection"] if r["mode"] == "lab"]))
    out.append(_lab_tile(ctx, "recovery", [r for r in latest["recovery"] if r["mode"] == "lab"]))
    out.append(_alert_tile(ctx, sorted(latest["alert-path"], key=lambda r: r["ts"], reverse=True), ar))
    if not saved:
        out.append(_tile("past", "ready", "None saved yet", "Turn a triaged incident into a repeatable scenario, "
                         "linked to its postmortem", PAST_SOURCE))
    else:
        keys = {s["key"] for s in saved}
        rows = [r for r in latest["past"] if r["scenario"] in keys]
        t = _replay_tile("past", rows, run, extra=f"{_plural(len(saved), 'scenario')} saved; run them from the tile")
        if rows and len(rows) < len(saved):
            t["reason"] = f"{len(saved) - len(rows)} saved but not run yet. " + t["reason"]
        out.append(t)
    drills = store.drills(200)
    open_d = [d for d in drills if not d["answered_at"]]
    done_d = [d for d in drills if d["answered_at"]]
    if open_d:
        out.append(_tile("drills", "needs_attention", f"{_plural(len(open_d), 'drill')} in progress",
                         f"{open_d[0]['person']} started {open_d[0]['started_at'][11:16]} UTC; the answer is hidden "
                         "until the diagnosis is recorded", "Practice"))
    elif done_d:
        d = done_d[0]
        out.append(_tile("drills", "done", f"Last: {d['score']['total']} of {d['score']['of']} ({d['person']})",
                         f"{_plural(len(done_d), 'drill')} scored", "Practice"))
    else:
        out.append(_tile("drills", "ready", "No drills yet", "A timed practice run: diagnose an incident with the "
                         "answer hidden, then see your score", "Practice"))
    practice = practice_summary(store)
    out.append(_practice_tile(ctx, practice))
    every = vf.latest_by_case({"runs": runs}, set(vf.SUITES) | set(vf.OTHER_CATEGORIES))
    regress = [r for r in every if r["regression"]]
    failing = [r for r in every if not r["passed"]]
    if not runs:
        out.append(_tile("scorecard", "unknown", "No runs yet", "Runs appear here as they finish"))
    else:
        line = f"{_plural(len(score['batches']), 'run')}, {_plural(len(regress), 'regression')}"
        reason = ("Regressed: " + "; ".join(f"{r['title']} ({r['regression']})" for r in regress[:2]) if regress
                  else f"{len(failing)} failing now" if failing else "Every case passes at its latest run")
        out.append(_tile("scorecard", "needs_attention" if regress or failing else "done", line, reason))
    return {"tiles": out, "score": score, "runs": runs, "hidden": sorted(hidden), "saved": saved,
            "open_drills": open_d, "done_drills": done_d, "latest": latest, "practice": practice}


def state(ctx: ToolContext, request: Request) -> dict[str, Any]:
    rt = ctx.rt
    store = rt.store
    run, ar = runner(ctx), alert_runner(ctx)
    try:
        t = tiles(ctx, request)
    except Exception as exc:  # noqa: BLE001 - every tile Unknown with the reason, never a blank page
        log.exception("verification state failed")
        reason = f"{type(exc).__name__}: {exc}"
        return {"tiles": [_tile(k, "unknown", "Couldn't read results", reason) for k, _ in TILES], "error": reason,
                "runs": [], "batches": [], "caveat": vf.CAVEAT, "running": run.running}
    learning = tool_url(ctx, request, "learning")
    saved = [{"key": s["key"], "title": s["title"], "incident_id": s["incident_id"], "expected": s["expected"],
              "created_by": s["created_by"], "created_at": s["created_at"],
              "postmortem_url": f"{learning}?doc={s['incident_id']}&tile=summary",
              "has_postmortem": bool(store.postmortem_versions(s["incident_id"]))} for s in t["saved"]]
    candidates, cand_err = _past_candidates(ctx, {s["incident_id"] for s in t["saved"]})
    open_briefs = []
    for d in t["open_drills"]:
        try:
            open_briefs.append(vf.drill_brief(store, d))
        except vf.VerificationError as exc:
            open_briefs.append({"id": d["id"], "person": d["person"], "started_at": d["started_at"],
                                "title": f"Drill {d['id']}", "error": str(exc)})
    done = [{"id": d["id"], "person": d["person"], "started_at": d["started_at"], "answered_at": d["answered_at"],
             "change_id": d["change_id"], "failure_class": d["failure_class"], "diagnosis": d["diagnosis"],
             "score": d["score"]} for d in t["done_drills"][:20]]
    am = rt.config.verification.alertmanager
    last_batch = run.last
    if last_batch:
        last_batch = {**last_batch, "results": [
            {"key": _alias(r["key"]), "category": r["category"], "passed": r["passed"], "duration_ms": r["duration_ms"],
             "title": "(drill in progress)", "detail": HIDDEN, "checks": [], "hidden": True}
            if r["key"] in set(t["hidden"]) else r for r in last_batch["results"]]}
    return {
        "tiles": t["tiles"], "caveat": vf.CAVEAT, "mode_text": vf.MODE_TEXT, "suites": vf.SUITES,
        "categories": {**vf.SUITES, **vf.OTHER_CATEGORIES},
        "running": run.running, "running_since": run.started_at, "running_suites": run.suites, "run_error": run.error,
        "last_batch": last_batch,
        "runs": t["runs"][:300], "batches": t["score"]["batches"][:50],
        # only saved past incidents are named (their key is an incident id); built-in keys can name the answer
        "hidden": [k for k in t["hidden"] if k.startswith("past-")], "hidden_count": len(t["hidden"]),
        "latest": t["latest"],
        "lab": {"commands": {k: v[0] for k, v in LAB_TILES.items()}, "rollout_signals": _rollout_signals()},
        "alert_path": {"configured": bool(am.url) or ctx.demo, "url": None if ctx.demo else am.url,
                       "service": vf.test_service(rt.config), "phrase": vf.CONFIRM_PHRASE, "running": alert_runner(ctx).running,
                       "error": ar.error, "timeout": rt.config.verification.alert_path_timeout_seconds,
                       "simulated": ctx.demo},
        "past": {"saved": saved, "candidates": candidates, "error": cand_err},
        "practice": t["practice"],
        "drills": {"open": open_briefs, "done": done, "choices": _drill_choices(store),
                   "classes": vf.CLASS_VALUES, "full_s": vf.DRILL_TIME_FULL_S, "half_s": vf.DRILL_TIME_HALF_S},
    }


def _rollout_signals() -> list[str]:
    from sre_kit.lab import rollout_signals

    return rollout_signals()


# --- routes -------------------------------------------------------------------------------------------

class ActorBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor: str = Field(default="", max_length=64)


class RunBody(ActorBody):
    suites: list[str] = Field(default_factory=lambda: ["all"], max_length=5)


class AlertBody(ActorBody):
    confirm: str = Field(max_length=40)


class PastBody(ActorBody):
    incident_id: str = Field(max_length=80)
    #: the change a person names as the cause; empty means "no change caused this"
    expected: str = Field(default="", max_length=120)


class DrillBody(ActorBody):
    choice: str = Field(max_length=10)


class AnswerBody(ActorBody):
    change_id: str = Field(default="", max_length=120)
    failure_class: str = Field(default="", max_length=40)
    diagnosis: str = Field(max_length=4000)


def _actor(body: ActorBody | None) -> str:
    return actions.actor_name(body.actor if body else None, "verification dashboard")


def routes(ctx: ToolContext) -> APIRouter:
    r = APIRouter(prefix="/api")
    rt = ctx.rt

    def step(fn):  # noqa: ANN001, ANN202
        try:
            return fn()
        except vf.VerificationError as exc:
            raise HTTPException(409, str(exc)) from None

    @r.get("/verification")
    def get_state(request: Request) -> dict[str, Any]:
        run = runner(ctx)
        if not run.running and run.last is None and run.error is None and not any(
                x["mode"] == "replay" and x["category"] in ("replay", "must-not-blame", "tool-failures")
                for x in rt.store.gameday_runs(50)):
            run.start(["replay", "must-not-blame", "tool-failures"], "verification dashboard (first run)")
        out = state(ctx, request)
        nxt = ctx.spec.next
        from sre_kit.dashboards.tools import is_built

        out["next_url"] = tool_url(ctx, request, nxt) if nxt and is_built(nxt) else None
        return out

    @r.post("/verification/run")
    def run_now(body: RunBody) -> dict[str, Any]:
        suites = body.suites or ["all"]
        for s in suites:
            if s != "all" and s not in vf.SUITES:
                raise HTTPException(400, f"unknown suite {s!r}")
        chosen = list(vf.SUITES) if "all" in suites else suites
        started = runner(ctx).start(chosen, _actor(body))
        rt.store.audit("verification.run", "started" if started else "already running", actor=_actor(body),
                       suites=",".join(chosen))
        return {"started": started, "suites": chosen}

    @r.post("/verification/alert-path")
    def alert_path(body: AlertBody) -> dict[str, Any]:
        if not ctx.demo and not rt.config.verification.alertmanager.url:
            raise HTTPException(409, "no Alertmanager URL: set verification.alertmanager.url")
        started = step(lambda: alert_runner(ctx).start(rt, actor=_actor(body), confirm=body.confirm))
        return {"started": started, "simulated": ctx.demo}

    @r.post("/verification/past")
    def save_past(body: PastBody) -> dict[str, Any]:
        iid = check_id(body.incident_id)
        expected = body.expected.strip() or None
        return step(lambda: vf.capture_past(rt, iid, expected, actor=_actor(body)))

    @r.post("/verification/drills")
    def start_drill(body: DrillBody) -> dict[str, Any]:
        person = actions.actor_name(body.actor, "")
        if not person:
            raise HTTPException(400, "enter your name first: a drill is scored for a person")
        scenarios = vf.drill_scenarios(rt.store)
        if body.choice == "random":
            sc = random.choice(scenarios)
        else:
            if not body.choice.isdigit() or int(body.choice) >= len(scenarios):
                raise HTTPException(400, "unknown scenario")
            sc = scenarios[int(body.choice)]
        return step(lambda: vf.start_drill(rt.store, sc.key, person))

    @r.post("/verification/drills/{drill_id}/answer")
    def answer(drill_id: int, body: AnswerBody) -> dict[str, Any]:
        return step(lambda: vf.answer_drill(rt.store, drill_id, change_id=body.change_id.strip() or None,
                                            failure_class=body.failure_class.strip() or None,
                                            diagnosis=body.diagnosis, actor=_actor(body)))

    return r


def stop(ctx: ToolContext) -> None:
    for b in ctx.background:
        if isinstance(b, (SuiteRunner, vf.AlertPathRunner)):
            b.stop()


# --- coverage, progress and the overview ------------------------------------------------------------

CAPABILITIES = [
    ("replay", "Logic replay: GameDay incidents and all nine signal groups"),
    ("must_not_blame", "Must not blame: no change named when none caused it"),
    ("tool_failures", "Tool failures: Prometheus down, missing data, repeats, LLM offline, hostile text"),
    ("live_detection", "Live detection in sre-kit-lab, timed"),
    ("recovery", "Recovery in sre-kit-lab with Stage 3's rollback"),
    ("alert_path", "Alert path: a test alert through Alertmanager becomes an incident"),
    ("past", "Past incidents as repeatable scenarios, linked to postmortems"),
    ("drills", "Timed drills with the answer hidden"),
    ("scorecard", "Scorecard with regressions against earlier runs"),
]


def _connected(ctx: ToolContext, key: str) -> tuple[bool, str]:
    rt = ctx.rt
    if ctx.demo:
        return False, "demo data only (not a real connection)"
    if key in ("replay", "must_not_blame", "tool_failures", "drills", "scorecard"):
        return True, "built in: replays need no connection"
    if key in ("live_detection", "recovery"):
        cat = key.replace("_", "-")
        n = sum(1 for r in rt.store.gameday_runs(500) if r["category"] == cat and r["mode"] == "lab")
        return (n > 0, f"{_plural(n, 'lab run')} recorded" if n else "never run in sre-kit-lab")
    if key == "alert_path":
        url = rt.config.verification.alertmanager.url
        return (bool(url), f"Alertmanager at {url}" if url else "verification.alertmanager.url is not set")
    if key == "past":
        n = len(rt.store.verify_scenarios())
        return (True, f"{_plural(n, 'saved scenario')}")
    return True, ""


def coverage(ctx: ToolContext) -> list[dict[str, Any]]:
    proofs = ctx.rt.store.proofs("verification")
    det = ctx.rt.store.proofs("detection")
    items = []
    for key, title in CAPABILITIES:
        try:
            connected, detail = _connected(ctx, key)
        except Exception as exc:  # noqa: BLE001
            connected, detail = False, f"couldn't check: {type(exc).__name__}"
        proof = proofs.get(key)
        if key == "live_detection" and det:
            newest = max(det.values(), key=lambda p: p["proven_at"])
            proof = {"environment": f"{newest['environment']} ({_plural(len(det), 'signal')})",
                     "proven_at": newest["proven_at"]}
        items.append({"capability": title, "key": key, "built": True, "built_detail": "tile and API",
                      "connected": connected, "connected_detail": detail, "proven": proof is not None,
                      "proven_at": proof["proven_at"] if proof else None,
                      "proven_detail": proof["environment"] if proof else "never proven in the lab"})
    return items


def progress(ctx: ToolContext, rec: Any) -> dict[str, str]:
    """Where an incident stands in Verification: is it a repeatable scenario, and does it pass?"""
    key = f"past-{rec.id}"
    if not any(s["key"] == key for s in ctx.rt.store.verify_scenarios()):
        return {"state": "ready", "text": "Not saved as a scenario"}
    runs = [r for r in ctx.rt.store.gameday_runs(500) if r["scenario"] == key]
    if not runs:
        return {"state": "ready", "text": "Saved; not replayed yet"}
    return ({"state": "done", "text": "Replay passes"} if runs[0]["passed"]
            else {"state": "needs_attention", "text": "Replay fails"})


def overview(ctx: ToolContext) -> dict[str, Any]:
    rt = ctx.rt
    root = ctx.root or ""
    open_incidents = len([i for i in rt.store.list_incidents(limit=200) if i.status != "resolved"])
    score = vf.scorecard(rt.store)
    every = vf.latest_by_case(score, set(vf.SUITES) | set(vf.OTHER_CATEGORIES))
    if not every:
        return {"state": "unknown", "state_text": STATE_TEXT["unknown"], "attention": 0, "needs": "Not run yet",
                "next_action": {"text": "Run the replays", "url": f"{root}/"}, "open_incidents": open_incidents}
    failing = [r for r in every if not r["passed"]]
    regress = [r for r in every if r["regression"]]
    lab = [r for r in every if r["mode"] == "lab"]
    parts = [f"{len(every) - len(failing)} of {len(every)} cases pass"]
    if regress:
        parts.append(_plural(len(regress), "regression"))
    if not lab:
        parts.append("replay only: never run in the lab")
    if failing or regress:
        st, nxt = "needs_attention", {"text": "See what fails", "url": f"{root}/?tile=scorecard"}
    else:
        st, nxt = "done", None
    return {"state": st, "state_text": STATE_TEXT[st], "attention": len(failing) + len(regress),
            "needs": "; ".join(parts), "next_action": nxt, "open_incidents": open_incidents}
