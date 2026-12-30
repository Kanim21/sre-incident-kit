"""Mitigation, step by step: preview, dry run, type the service name, execute, record.

Every step is written to the append-only audit log, failures included. The rules:

* Only an option the kit ranks as ``execute`` can be previewed. Its command is one of
  the allowed forms, and it is checked again at every step.
* A dry run is required before approval wherever the command supports one (kubectl
  ``rollout undo`` and ``scale``, server-side). It is read-only, so it runs even with
  execution off. It still needs ``execution.kube_context``.
* An approval needs: the service name typed exactly, a reason, an approver, no failed
  safety check, and acceptance of any warnings. It expires after
  ``execution.approval_ttl_seconds`` (at most five minutes) and works once. It becomes
  void if the target changed since the preview: the facts are read again and hashed at
  execution.
* Only one execution per target can run at a time, across tabs and processes. A lock
  row in SQLite and the single-use approval make sure of this.
* Execution needs ``execution.enabled`` and a ``kube_context`` (and Argo CD credentials
  for ``argocd``). Demo mode never executes: the run is recorded as *simulated* and the
  command runner is never called.
* After an execution, a manual action or wait-and-watch, the original signals are
  watched for ``execution.recovery_window_minutes``. The result is Recovered,
  Not recovered or Unknown, and a hand-off goes to the incident timeline for the
  Response tool. This module never sends a message and never closes an incident.
"""

from __future__ import annotations

import logging
import os
import secrets
import shlex
import subprocess
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from sre_kit.adapters.github import GitHubError, RevertPlan
from sre_kit.models import AnalysisWindows, EvidenceBundle, MitigationAction, utcnow
from sre_kit.store import parse_ts
from sre_kit.stages.s2_triage import TriageConfig, run_checks
from sre_kit.stages.s3_mitigate import execution_argv, execution_blockers, validate_command
from sre_kit.stages.s3_options import Option, build_options, preview

log = logging.getLogger("sre_kit.mitigation")

#: demo mode watches recovery this long (simulated), so the flow can be walked through quickly
DEMO_WATCH_SECONDS = 20.0
#: how often a live watch re-reads the signals
POLL_SECONDS = 30.0
MAX_REASON = 500

#: runner(argv, env, timeout, on_output) -> exit code; injectable so tests never run anything
StreamRunner = Callable[[list[str], dict[str, str], float, Callable[[str], None]], int]


class FlowError(Exception):
    """A step was refused; the message says why and what to do."""


def _id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(6)}"


# --- options ---------------------------------------------------------------------------------

def bundle_for(rt, incident_id: str) -> EvidenceBundle:  # noqa: ANN001 - Runtime
    bundle = rt.store.latest_evidence(incident_id)
    if bundle is None:
        raise FlowError("this incident has no triage evidence yet; run Triage first")
    bundle.mitigations = rt.store.mitigations(incident_id)
    return bundle


def options_for(rt, incident_id: str, change_id: str | None = None) -> tuple[EvidenceBundle, list[Option]]:  # noqa: ANN001
    bundle = bundle_for(rt, incident_id)
    return bundle, build_options(bundle, rt.config, rt.cluster_facts(), changes=rt.changes().all(),
                                 change_id=change_id, demo=rt.demo)


def find_option(rt, incident_id: str, option_id: str) -> tuple[EvidenceBundle, Option]:  # noqa: ANN001
    change_id = option_id.split(":", 1)[1] if option_id.startswith(("rollback:", "git_revert:")) else None
    bundle, opts = options_for(rt, incident_id, change_id if change_id not in (None, "none") else None)
    opt = next((o for o in opts if o.id == option_id), None)
    if opt is None:
        raise FlowError(f"option {option_id!r} isn't available for this incident any more")
    return bundle, opt


# --- preview and dry run ---------------------------------------------------------------------

def make_preview(rt, incident_id: str, option_id: str, *, actor: str) -> dict[str, Any]:  # noqa: ANN001
    try:
        _, opt = find_option(rt, incident_id, option_id)
        pv = preview(opt, rt.config, rt.cluster_facts())
    except (FlowError, ValueError) as exc:
        rt.store.audit("mitigation.preview", "refused", actor=actor, incident_id=incident_id, option=option_id,
                       error=str(exc))
        raise FlowError(str(exc)) from None
    pid = _id("pv")
    data = {"preview": pv.model_dump(), "option": opt.model_dump(), "needs_ack": opt.needs_ack, "dry_run": None,
            "blockers": execution_blockers(rt.config, demo=rt.demo, command=opt.command)}
    rt.store.add_preview(pid, incident_id, option_id=opt.id, command=opt.command or "", target_hash=pv.target_hash,
                         data=data)
    rt.store.audit("mitigation.preview", "ok", actor=actor, incident_id=incident_id, option=opt.id,
                   command=shlex.join(pv.argv), context=pv.context, current=pv.current, target=pv.target,
                   preview_id=pid)
    return {"id": pid, **data}


def _own_preview(rt, incident_id: str, preview_id: str) -> dict[str, Any]:  # noqa: ANN001
    pv = rt.store.preview(preview_id)
    if pv is None or pv["incident_id"] != incident_id:
        raise FlowError("unknown preview; preview again")
    return pv


def dry_run(rt, incident_id: str, preview_id: str, *, actor: str) -> dict[str, Any]:  # noqa: ANN001
    pv = _own_preview(rt, incident_id, preview_id)
    data = pv["data"]
    p = data["preview"]
    if not p["dry_run_supported"]:
        raise FlowError(p["dry_run_note"])
    try:
        validate_command(pv["command"], rt.config)
        argv = execution_argv(shlex.split(pv["command"]), rt.config)
        if not rt.demo and not rt.config.execution.kube_context:
            raise FlowError("execution.kube_context is not set, so the kit won't run even a dry run "
                            "(it never uses whatever context is current)")
        code, output = rt.cluster_facts().dry_run(argv)
    except Exception as exc:  # noqa: BLE001 - every failure is recorded
        msg = str(exc) if isinstance(exc, FlowError | ValueError) else f"{type(exc).__name__}: {exc}"
        data["dry_run"] = {"ok": False, "exit_code": None, "output": msg[:4000], "at": utcnow().isoformat()}
        rt.store.set_preview_data(preview_id, data)
        rt.store.audit("mitigation.dry_run", "error", actor=actor, incident_id=incident_id, preview_id=preview_id,
                       error=msg[:500])
        return data["dry_run"]
    data["dry_run"] = {"ok": code == 0, "exit_code": code, "output": output[-4000:], "at": utcnow().isoformat(),
                       "simulated": rt.demo}
    rt.store.set_preview_data(preview_id, data)
    rt.store.audit("mitigation.dry_run", "ok" if code == 0 else "error", actor=actor, incident_id=incident_id,
                   preview_id=preview_id, exit_code=code, simulated=rt.demo)
    return data["dry_run"]


# --- approval ----------------------------------------------------------------------------------

def _fresh_hash(rt, incident_id: str, option_id: str) -> tuple[Option, str]:  # noqa: ANN001
    _, opt = find_option(rt, incident_id, option_id)
    return opt, preview(opt, rt.config, rt.cluster_facts()).target_hash


def approve(rt, incident_id: str, preview_id: str, *, typed_service: str, reason: str, approver: str,  # noqa: ANN001
            accept_risks: bool = False) -> dict[str, Any]:
    def refuse(msg: str) -> FlowError:
        rt.store.audit("mitigation.approval", "refused", actor=approver or None, incident_id=incident_id,
                       preview_id=preview_id, error=msg)
        return FlowError(msg)

    rec = rt.store.get_incident(incident_id)
    pv = _own_preview(rt, incident_id, preview_id)
    data, ttl = pv["data"], rt.config.execution.approval_ttl_seconds
    created = parse_ts(pv["created_at"])
    if utcnow() - created > timedelta(seconds=ttl):
        raise refuse("the preview is older than the approval window; preview again")
    if typed_service.strip() != rec.incident.service:
        raise refuse(f"type the service name exactly ({rec.incident.service}) to approve")
    approver, reason = approver.strip()[:64], reason.strip()
    if not approver:
        raise refuse("say who approves")
    if not reason or len(reason) > MAX_REASON:
        raise refuse(f"give a reason (1-{MAX_REASON} characters)")
    if data["preview"]["dry_run_supported"] and not (data.get("dry_run") or {}).get("ok"):
        raise refuse("run the dry run first (and it must succeed)")
    try:
        opt, now_hash = _fresh_hash(rt, incident_id, pv["option_id"])
    except (FlowError, ValueError) as exc:
        raise refuse(str(exc)) from None
    if now_hash != pv["target_hash"]:
        raise refuse("the target changed since the preview; preview again")
    failed = [c for c in opt.checks if c.state == "fail"]
    if failed:
        raise refuse("safety check failed: " + "; ".join(f"{c.title}: {c.detail}" for c in failed))
    if opt.needs_ack and not accept_risks:
        raise refuse("accept the warnings first: " + "; ".join(opt.needs_ack))
    blockers = execution_blockers(rt.config, demo=False, command=opt.command)
    if blockers and not rt.demo:
        raise refuse("execution isn't possible: " + "; ".join(blockers))
    aid = _id("ap")
    row = rt.store.add_approval(aid, incident_id, preview_id=preview_id, option_id=opt.id, command=pv["command"],
                                target_hash=pv["target_hash"], approver=approver, reason=reason, ttl_seconds=ttl)
    rt.store.audit("mitigation.approval", "ok", actor=approver, incident_id=incident_id, approval_id=aid,
                   preview_id=preview_id, command=pv["command"], reason=reason, accepted=opt.needs_ack,
                   expires_at=row["expires_at"].isoformat())
    rt.store.add_mitigation(incident_id, MitigationAction(change_id=opt.change_id, command=pv["command"],
                                                          mode="approved", output=reason, operator=approver))
    return row


# --- execution -------------------------------------------------------------------------------

def _env(argv: list[str], config) -> dict[str, str]:  # noqa: ANN001
    env = dict(os.environ)
    if argv and argv[0] == "argocd":
        # credentials go through the environment, never argv (argv is visible in `ps`)
        env["ARGOCD_SERVER"] = (config.argocd.url or "").split("://", 1)[-1].rstrip("/")
        env["ARGOCD_AUTH_TOKEN"] = config.argocd.token() or ""
    return env


def stream_runner(argv: list[str], env: dict[str, str], timeout: float, on_output: Callable[[str], None]) -> int:
    """Run ``argv`` (no shell), passing output on as it arrives; kill it at ``timeout``."""
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)  # noqa: S603
    reader = threading.Thread(target=lambda: [on_output(line) for line in proc.stdout or []], daemon=True)
    reader.start()
    try:
        code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        on_output(f"\n[sre-kit] killed after {timeout:.0f}s (execution.command_timeout_seconds)\n")
        code = -9
    reader.join(5)
    return code


def _lock_key(command: str, config) -> str:  # noqa: ANN001
    t = validate_command(command, config)
    return f"{t.kind}/{t.namespace or '-'}/{t.name}"


class Flow:
    """Executions and recovery watches for one process (the dashboard keeps one)."""

    def __init__(self, rt, *, runner: StreamRunner | None = None) -> None:  # noqa: ANN001
        self.rt = rt
        self.runner = runner or stream_runner
        self.threads: list[threading.Thread] = []
        self.stopping = threading.Event()
        self.watch_seconds: float | None = None  # override (tests)

    def _spawn(self, name: str, fn: Callable[[], None]) -> None:
        t = threading.Thread(target=fn, name=name, daemon=True)
        self.threads = [x for x in self.threads if x.is_alive()] + [t]
        t.start()

    def wait(self, timeout: float = 30.0) -> None:
        for t in list(self.threads):
            t.join(timeout)

    def stop(self) -> None:
        self.stopping.set()
        self.wait(5.0)

    # -- execute -----------------------------------------------------------------------------

    def execute(self, incident_id: str, approval_id: str, *, actor: str) -> dict[str, Any]:
        rt = self.rt

        def refuse(msg: str, *, void: bool = False) -> FlowError:
            if void:
                rt.store.void_approval(approval_id, msg)
            rt.store.audit("mitigation.execute", "refused", actor=actor, incident_id=incident_id,
                           approval_id=approval_id, error=msg)
            return FlowError(msg)

        ap = rt.store.approval(approval_id)
        if ap is None or ap["incident_id"] != incident_id:
            raise refuse("unknown approval")
        if ap["void_reason"]:
            raise refuse(f"the approval is void: {ap['void_reason']}")
        if ap["used_at"]:
            raise refuse("the approval was already used; each approval works once")
        if utcnow() >= ap["expires_at"]:
            raise refuse("the approval expired; preview and approve again")
        try:
            opt, now_hash = _fresh_hash(rt, incident_id, ap["option_key"])
        except (FlowError, ValueError) as exc:
            raise refuse(f"couldn't re-check the target: {exc}", void=True) from None
        if now_hash != ap["target_hash"] or opt.command != ap["command"]:
            raise refuse("the target changed since the preview; the approval is void. Preview again.", void=True)
        blockers = [] if rt.demo else execution_blockers(rt.config, demo=False, command=ap["command"])
        if blockers:
            raise refuse("; ".join(blockers))
        key = _lock_key(ap["command"], rt.config)
        stale = timedelta(seconds=rt.config.execution.command_timeout_seconds + 60)
        if not rt.store.take_lock(key, approval_id, stale_after=stale):
            raise refuse(f"another execution on {key} is running (another tab or process)")
        if not rt.store.use_approval(approval_id):
            rt.store.release_lock(key, approval_id)
            raise refuse("the approval was already used, expired or was voided")
        run_id = _id("run")
        argv = execution_argv(shlex.split(ap["command"]), rt.config)
        rt.store.add_run(run_id, incident_id, option_id=opt.id, command=shlex.join(argv), state="running",
                         approval_id=approval_id)
        rt.store.audit("mitigation.execute", "started", actor=actor, incident_id=incident_id, run_id=run_id,
                       approval_id=approval_id, command=shlex.join(argv), simulated=rt.demo)
        if rt.demo:
            out = (f"SIMULATED (demo mode never executes). Would run:\n  {shlex.join(argv)}\n"
                   "No command was run and nothing was changed.\n")
            rt.store.update_run(run_id, output=out, state="simulated", exit_code=0, finished=True)
            rt.store.release_lock(key, approval_id)
            rt.store.add_mitigation(incident_id, MitigationAction(change_id=opt.change_id, command=shlex.join(argv),
                                                                  mode="simulated", exit_code=0, output=out,
                                                                  operator=actor))
            rt.store.audit("mitigation.execute", "simulated", actor=actor, incident_id=incident_id, run_id=run_id)
            self.watch(incident_id, run_id, opt.id, actor=actor)
            return {"run_id": run_id, "state": "simulated"}

        def work() -> None:
            buf: list[str] = []
            last = [0.0]

            def on_output(chunk: str) -> None:
                buf.append(chunk)
                if time.monotonic() - last[0] > 0.5:
                    last[0] = time.monotonic()
                    rt.store.update_run(run_id, output="".join(buf))

            try:
                code = self.runner(argv, _env(argv, rt.config), float(rt.config.execution.command_timeout_seconds),
                                   on_output)
            except Exception as exc:  # noqa: BLE001 - a failure to start is a failed execution
                buf.append(f"[sre-kit] couldn't run: {type(exc).__name__}: {exc}\n")
                code = None
            output = "".join(buf)
            ok = code == 0
            rt.store.update_run(run_id, output=output, state="done" if ok else "failed",
                                exit_code=code if code is not None else -1, finished=True)
            rt.store.release_lock(key, approval_id)
            rt.store.add_mitigation(incident_id, MitigationAction(
                change_id=opt.change_id, command=shlex.join(argv), mode="executed" if ok else "failed",
                exit_code=code, output=output[-4000:], operator=actor))
            rt.store.audit("mitigation.execute", "ok" if ok else "error", actor=actor, incident_id=incident_id,
                           run_id=run_id, exit_code=code)
            if ok:
                self.watch(incident_id, run_id, opt.id, actor=actor)

        self._spawn(f"execute-{run_id}", work)
        return {"run_id": run_id, "state": "running"}

    # -- manual actions and wait-and-watch ------------------------------------------------------

    def manual(self, incident_id: str, option_id: str, *, actor: str, note: str) -> dict[str, Any]:
        """Record that a copy-only action (or a merged revert) was done by hand, or start waiting; then watch."""
        rt = self.rt
        _, opt = find_option(rt, incident_id, option_id)
        if opt.mode in ("execute", "unavailable"):
            raise FlowError("this option is run through preview and approval, not marked by hand"
                            if opt.mode == "execute" else "this option isn't available")
        note = note.strip()[:MAX_REASON]
        if opt.mode != "watch" and not note:
            raise FlowError("say what you did (for example: merged PR #12 and Argo CD synced)")
        run_id = _id("run")
        text = note or "waiting and watching"
        rt.store.add_run(run_id, incident_id, option_id=opt.id, command=None, state="manual")
        rt.store.update_run(run_id, output=text, finished=True)
        rt.store.add_mitigation(incident_id, MitigationAction(change_id=opt.change_id, command=None, mode="manual",
                                                              output=f"{opt.title}: {text}", operator=actor))
        rt.store.audit("mitigation.manual", "ok", actor=actor, incident_id=incident_id, option=opt.id, note=text)
        self.watch(incident_id, run_id, opt.id, actor=actor)
        return {"run_id": run_id, "state": "manual"}

    # -- recovery -------------------------------------------------------------------------------

    def window(self) -> float:
        if self.watch_seconds is not None:
            return self.watch_seconds
        return DEMO_WATCH_SECONDS if self.rt.demo else self.rt.config.execution.recovery_window_minutes * 60.0

    def watch(self, incident_id: str, run_id: str, option_id: str, *, actor: str) -> str:
        rt = self.rt
        wid = _id("watch")
        seconds = self.window()
        start = utcnow()
        rt.store.add_watch(wid, incident_id, run_id=run_id, option_id=option_id,
                           until=start + timedelta(seconds=seconds))
        rt.store.audit("mitigation.recovery", "started", actor=actor, incident_id=incident_id, watch_id=wid,
                       run_id=run_id, seconds=seconds)

        def work() -> None:
            deadline = time.monotonic() + seconds
            state, detail = "Unknown", "the watch was stopped before the end of the period"
            while not self.stopping.is_set():
                left = deadline - time.monotonic()
                if left <= 0:
                    state, detail = self.judge(incident_id, option_id, start, final=True)
                    break
                st, det = self.judge(incident_id, option_id, start, final=False)
                rt.store.update_watch(wid, state="watching", detail=det)
                self.stopping.wait(min(left, POLL_SECONDS if not rt.demo else 1.0))
            rt.store.update_watch(wid, state=state, detail=detail)
            rt.store.add_mitigation(incident_id, MitigationAction(change_id=None, command=None, mode="recovery",
                                                                  recovery=state, output=detail, operator=actor,
                                                                  recovered_at=utcnow() if state == "Recovered"
                                                                  else None))
            rt.store.audit("mitigation.recovery", state, actor=actor, incident_id=incident_id, watch_id=wid,
                           detail=detail[:500])
            try:
                handoff(rt, incident_id, actor=actor, auto=True)
            except FlowError as exc:
                log.warning("hand-off for %s failed: %s", incident_id, exc)

        self._spawn(f"watch-{wid}", work)
        return wid

    def judge(self, incident_id: str, option_id: str, since: datetime, *, final: bool) -> tuple[str, str]:
        """Recovered, Not recovered or Unknown, from the signals that fired originally."""
        rt = self.rt
        try:
            bundle = bundle_for(rt, incident_id)
        except FlowError as exc:
            return "Unknown", str(exc)
        fired = [s for s in bundle.signals if s.state == "fired"]
        if not fired:
            return "Unknown", "no signal fired in the triage evidence, so there's nothing to watch"
        names = ", ".join(s.name for s in fired)
        if rt.demo:
            hit = (option_id.split(":", 1)[-1] == bundle.likely_change_id
                   and option_id.startswith(("rollback:", "git_revert:")))
            if not final:
                return "watching", f"(demo, simulated) watching {names}"
            return (("Recovered", f"(demo, simulated) {names} back under threshold") if hit else
                    ("Not recovered", f"(demo, simulated) {names} still over threshold"))
        now = utcnow()
        svc = rt.config.service(bundle.incident.service)
        ns = svc.namespace if svc else bundle.incident.namespace
        w = bundle.windows
        start = since + (now - since) / 2 if final else since  # let the change settle before the verdict
        windows = AnalysisWindows(baseline_start=w.baseline_start, baseline_end=w.baseline_end,
                                  incident_start=start, incident_end=now)
        try:
            frame = rt.metrics().fetch(bundle.incident.service, ns, w.baseline_start, now)
            reports = {r.name: r for r in run_checks(frame, windows, TriageConfig())}
        except Exception as exc:  # noqa: BLE001 - no data is Unknown, never healthy
            return "Unknown", f"couldn't read the signals: {type(exc).__name__}: {exc}"
        now_fired = [s.name for s in fired if reports.get(s.name) and reports[s.name].state == "fired"]
        unknown = [s.name for s in fired if not reports.get(s.name) or reports[s.name].state == "unknown"]
        since_txt = f"since {start:%H:%M:%S}Z"
        if now_fired:
            return "Not recovered", f"still firing {since_txt}: {', '.join(now_fired)}"
        if unknown:
            return "Unknown", f"no data {since_txt} for: {', '.join(unknown)}"
        return "Recovered", f"back under threshold {since_txt}: {names}"


# --- hand-off -----------------------------------------------------------------------------------

def handoff_text(rt, incident_id: str) -> str | None:  # noqa: ANN001
    runs = rt.store.runs(incident_id)
    if not runs:
        return None
    run = runs[0]
    watch = next((w for w in rt.store.watches(incident_id) if w["run_id"] == run["id"]), None)
    try:
        _, opt = find_option(rt, incident_id, run["option_id"])
        title = opt.title
    except FlowError:
        title = run["option_id"]
    result = {"done": f"executed, exit {run['exit_code']}", "failed": f"failed, exit {run['exit_code']}",
              "simulated": "simulated in demo mode (nothing ran)", "manual": f"done by hand ({run['output'][:200]})",
              "running": "still running"}.get(run["state"], run["state"])
    if watch is None:
        recovery = "not watched"
    elif watch["state"] == "watching":
        recovery = "Unknown (still watching)"
    else:
        recovery = f"{watch['state']} ({watch['detail'][:200]})"
    cmd = f" `{run['command']}`" if run["command"] else ""
    return f"Mitigation: {title}{cmd}. Result: {result}. Recovery: {recovery}."


def handoff(rt, incident_id: str, *, actor: str, auto: bool = False) -> dict[str, Any]:  # noqa: ANN001
    """Write the chosen action, its result and the recovery state to the incident timeline. Sends nothing."""
    text = handoff_text(rt, incident_id)
    if text is None:
        raise FlowError("nothing to hand off yet: no mitigation was run, done or watched")
    last = next((e for e in reversed(rt.store.timeline(incident_id)) if e.kind == "handoff"), None)
    if last is not None and last.text == text:
        return {"text": text, "sent": False, "note": "the timeline already has this hand-off"}
    rt.store.add_timeline(incident_id, "handoff", text, author=actor)
    rt.store.audit("mitigation.handoff", "ok", actor=actor, incident_id=incident_id, auto=auto, text=text)
    return {"text": text, "sent": True}


# --- Git revert as a draft pull request ------------------------------------------------------------

def prepare_pr(rt, incident_id: str, option_id: str, *, actor: str) -> dict[str, Any]:  # noqa: ANN001
    def refuse(msg: str) -> FlowError:
        rt.store.audit("mitigation.pr_prepare", "error", actor=actor, incident_id=incident_id, option=option_id,
                       error=msg)
        return FlowError(msg)

    try:
        _, opt = find_option(rt, incident_id, option_id)
    except FlowError as exc:
        raise refuse(str(exc)) from None
    if opt.key != "git_revert" or opt.mode != "draft_pr" or not opt.target:
        raise refuse("a draft pull request needs a Git revert option with a repository and GitHub configured")
    gh = rt.github()
    if gh is None:
        raise refuse("GitHub isn't configured (github.url and the SRE_KIT_GITHUB_TOKEN environment variable)")
    try:
        plan = gh.prepare_revert(opt.target["repo"], opt.target["sha"], change_id=opt.change_id or "")
    except GitHubError as exc:
        raise refuse(str(exc)) from None
    did = _id("pr")
    rt.store.add_pr_draft(did, incident_id, change_id=opt.change_id or "", repo=plan.repo, base=plan.base,
                          branch=plan.branch, diff_hash=plan.diff_hash, data=plan.to_dict())
    rt.store.audit("mitigation.pr_prepare", "ok", actor=actor, incident_id=incident_id, draft_id=did, repo=plan.repo,
                   branch=plan.branch, base=plan.base, diff_hash=plan.diff_hash, simulated=rt.demo)
    return {"id": did, "repo": plan.repo, "base": plan.base, "branch": plan.branch, "diff": plan.diff,
            "diff_hash": plan.diff_hash, "files": [f.path for f in plan.files], "message": plan.message}


def open_pr(rt, incident_id: str, draft_id: str, *, repo: str, branch: str, diff_hash: str,  # noqa: ANN001
            actor: str) -> dict[str, Any]:
    def refuse(msg: str) -> FlowError:
        rt.store.audit("mitigation.pr_open", "refused", actor=actor, incident_id=incident_id, draft_id=draft_id,
                       error=msg)
        return FlowError(msg)

    draft = rt.store.pr_draft(draft_id)
    if draft is None or draft["incident_id"] != incident_id:
        raise refuse("unknown draft; prepare it again")
    if (repo.strip(), branch.strip(), diff_hash.strip()) != (draft["repo"], draft["branch"], draft["diff_hash"]):
        raise refuse("confirm the repository, branch and diff exactly as shown")
    if draft["branch"] == draft["base"]:
        raise refuse("refusing to write to the default branch")
    if not rt.store.claim_pr_draft(draft_id):
        raise refuse(f"this draft was already {draft['state']}; prepare a new one")
    gh = rt.github()
    if gh is None:
        rt.store.finish_pr_draft(draft_id, url=None, error="GitHub isn't configured")
        raise refuse("GitHub isn't configured")
    plan = RevertPlan.from_dict(draft["data"])
    body = (f"Reverts {plan.sha[:12]} for incident {incident_id} (change {draft['change_id']}).\n\n"
            "Opened as a **draft** by sre-incident-kit. It never merges, approves or pushes to the default "
            "branch: review it, merge it and let your GitOps sync apply it.")
    try:
        url = gh.open_revert(plan, body=body)
    except GitHubError as exc:
        rt.store.finish_pr_draft(draft_id, url=None, error=str(exc))
        rt.store.audit("mitigation.pr_open", "error", actor=actor, incident_id=incident_id, draft_id=draft_id,
                       error=str(exc))
        raise FlowError(str(exc)) from None
    if rt.demo:
        url = f"{url} (simulated in demo mode: nothing was sent to GitHub)"
    rt.store.finish_pr_draft(draft_id, url=url, error=None)
    rt.store.audit("mitigation.pr_open", "ok", actor=actor, incident_id=incident_id, draft_id=draft_id, url=url,
                   branch=plan.branch, base=plan.base, simulated=rt.demo)
    rt.store.add_timeline(incident_id, "mitigation", f"Draft revert pull request opened: {url}", author=actor)
    return {"url": url, "branch": plan.branch, "base": plan.base}
