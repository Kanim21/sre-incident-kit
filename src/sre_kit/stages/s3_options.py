"""Stage 3 - Mitigate: compare the options, check that they are safe, and preview one.

Everything here is deterministic Python over the saved evidence and read-only facts about
the targets (:mod:`sre_kit.adapters.cluster`). The LLM plays no part: it never ranks an
option and never picks a command.

Options: rollback, Git revert, scale, canary abort, flag off, failover and wait-and-watch.
Each has a reason, a risk (with why), an expected effect, and how it would be done:

* ``execute`` - one of the allowed command forms in :mod:`sre_kit.stages.s3_mitigate`,
  run only after a preview, a dry run where supported, and a fresh approval;
* ``draft_pr`` - a Git revert opened as a **draft** pull request after you confirm the
  repository, branch and diff (never merged, approved or pushed to the default branch);
* ``copy`` - text to copy and run yourself (Terraform, feature flags and failover are
  always copy-only);
* ``watch`` - do nothing and watch the original signal;
* ``unavailable`` - not possible here, with the reason.

Ranking is safest first: options you can use now come before blocked and unavailable
ones; among them lower risk wins, then the stronger expected effect.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import shlex
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from sre_kit.adapters.cluster import ClusterFacts, FactsError
from sre_kit.config import Config, ServiceConfig
from sre_kit.models import ChangeEvent, ChangeKind, EvidenceBundle, FailureClass
from sre_kit.stages.s3_mitigate import CommandTarget, execution_argv, plan_for_change, validate_command

CheckState = Literal["pass", "warn", "fail", "unknown", "n/a"]
Risk = Literal["low", "medium", "high"]
Effect = Literal["likely", "possible", "unlikely", "none"]
Mode = Literal["execute", "draft_pr", "copy", "watch", "unavailable"]
RISK_RANK = {"low": 0, "medium": 1, "high": 2}
EFFECT_RANK = {"likely": 0, "possible": 1, "unlikely": 2, "none": 3}
SAFETY = [("target_exists", "Target exists"), ("history_exists", "History exists"),
          ("auto_sync", "Auto-sync and self-heal"), ("migrations", "Database migrations since the target version"),
          ("replicas", "Enough healthy replicas"), ("rollout_in_progress", "No other rollout in progress")]
MIGRATION = re.compile(r"\bmigrat(e|es|ed|ion|ions)\b|\bschema\b|\balembic\b|\bflyway\b|\bliquibase\b", re.I)
SHA = re.compile(r"^[0-9a-f]{7,40}$")


class SafetyCheck(BaseModel):
    key: str
    title: str
    state: CheckState
    detail: str


class Option(BaseModel):
    """One way to mitigate, with everything needed to judge it."""

    id: str
    key: Literal["rollback", "git_revert", "scale", "canary_abort", "flag_off", "failover", "wait"]
    title: str
    change_id: str | None = None
    reason: str
    risk: Risk
    risk_reason: str
    effect: Effect
    expected_effect: str
    mode: Mode
    command: str | None = None
    copy_text: str | None = None
    #: why it can't be used now (failed safety checks, missing configuration)
    blocked: list[str] = Field(default_factory=list)
    checks: list[SafetyCheck] = Field(default_factory=list)
    dry_run_supported: bool = False
    target: dict[str, Any] | None = None
    recommended: bool = False
    recommend_reason: str | None = None
    rank: int = 0

    @property
    def usable(self) -> bool:
        return self.mode != "unavailable" and not self.blocked

    @property
    def needs_ack(self) -> list[str]:
        """Checks that didn't pass but don't block: the approver must accept them."""
        return [f"{c.title}: {c.detail}" for c in self.checks if c.state in ("warn", "unknown")]


class Preview(BaseModel):
    """Exactly what would run, where, and from which version to which."""

    option_id: str
    command: str
    argv: list[str]
    context: str
    current: str
    target: str
    dry_run_supported: bool
    dry_run_note: str
    target_hash: str
    facts_label: str


# --- helpers ------------------------------------------------------------------------------

def _check(key: str, state: CheckState, detail: str) -> SafetyCheck:
    return SafetyCheck(key=key, title=dict(SAFETY)[key], state=state, detail=detail)


def _safe(fn, *args):  # noqa: ANN001, ANN202 - small adapter: facts call or the error text
    try:
        return fn(*args), None
    except FactsError as exc:
        return None, str(exc)


def is_migration(change: ChangeEvent) -> bool:
    """A change that looks like a database migration (metadata ``migration: true`` or its summary)."""
    return change.metadata.get("migration", "").lower() in ("true", "yes", "1") or bool(MIGRATION.search(change.diff_summary))


def _fired(bundle: EvidenceBundle) -> list[str]:
    return [s.name for s in bundle.signals if s.state == "fired"]


def _classes(bundle: EvidenceBundle) -> set[FailureClass]:
    return {s.failure_class for s in bundle.signals if s.state == "fired"}


def _change(bundle: EvidenceBundle, change_id: str | None) -> ChangeEvent | None:
    if change_id is None:
        return None
    cand = bundle.candidate(change_id)
    if cand:
        return cand.change
    return next((c for c in bundle.later_changes if c.id == change_id), None)


def _score(bundle: EvidenceBundle, change_id: str | None) -> float | None:
    cand = bundle.candidate(change_id) if change_id else None
    return cand.score if cand else None


def _change_effect(bundle: EvidenceBundle, change: ChangeEvent) -> tuple[Effect, str]:
    if bundle.likely_change_id == change.id:
        return "likely", f"reverts {change.id}, the likely change (score {_score(bundle, change.id):.2f})"
    score = _score(bundle, change.id)
    if score is not None and score >= 0.4:
        return "possible", f"reverts {change.id} (score {score:.2f}; not the likely change)"
    return "unlikely", f"reverts {change.id}, which the evidence doesn't point to" + (
        f" (score {score:.2f})" if score is not None else " (it came after the onset)")


# --- safety checks ------------------------------------------------------------------------

def _replicas(facts: ClusterFacts, svc: ServiceConfig, *, required: bool) -> SafetyCheck:
    if not svc.deployments:
        return _check("replicas", "unknown" if required else "n/a",
                      "no deployments listed for this service, so replicas can't be checked")
    low, unknown, seen = [], [], []
    for name in svc.deployments:
        dep, err = _safe(facts.deployment, svc.namespace, name)
        if err:
            unknown.append(f"{name}: {err}")
        elif dep is None:
            unknown.append(f"{name}: not found")
        else:
            seen.append(f"{name} {dep.ready}/{dep.replicas} ready")
            if dep.ready < svc.scale.min_replicas:
                low.append(f"{name} has {dep.ready} ready (minimum {svc.scale.min_replicas})")
    if low:
        return _check("replicas", "warn", "; ".join(low) + ". Pods restart during the change.")
    if unknown:
        return _check("replicas", "unknown", "; ".join(unknown))
    return _check("replicas", "pass", ", ".join(seen))


def _migrations(change: ChangeEvent | None, since: datetime | None, service: str,
                changes: list[ChangeEvent]) -> SafetyCheck:
    start = since or (change.timestamp if change else None)
    if start is None:
        return _check("migrations", "unknown", "the target version's time is unknown")
    found = [c for c in changes if c.service == service and c.timestamp >= start and is_migration(c)]
    if found:
        return _check("migrations", "warn", "migration since the target version: " + "; ".join(
            f"{c.id} at {c.timestamp:%m-%d %H:%M}Z ({c.diff_summary[:80]})" for c in found)
            + ". Check the old version works with the new schema.")
    return _check("migrations", "pass", f"no migration among the change events recorded for {service} "
                                        f"since {start:%Y-%m-%d %H:%M}Z")


def _managed(facts: ClusterFacts, app_name: str | None, what: str) -> SafetyCheck:
    if not app_name:
        return _check("auto_sync", "pass", f"{what} isn't managed by an Argo CD application")
    app, err = _safe(facts.app, app_name)
    if err:
        return _check("auto_sync", "unknown", f"managed by Argo CD app {app_name}; couldn't read it: {err}")
    if app is None:
        return _check("auto_sync", "unknown", f"managed by Argo CD app {app_name}, which wasn't found")
    if app.self_heal:
        return _check("auto_sync", "fail", f"Argo CD app {app_name} has self-heal on: it would undo a direct "
                      "change within minutes. Use the Git revert option (the kit never turns self-heal off).")
    if app.auto_sync:
        return _check("auto_sync", "warn", f"Argo CD app {app_name} has automated sync: the next sync of Git "
                      "would undo a direct change. Revert in Git too.")
    return _check("auto_sync", "pass", f"Argo CD app {app_name}: automated sync is off")


def checks_for(target: CommandTarget, change: ChangeEvent | None, config: Config, facts: ClusterFacts,
               changes: list[ChangeEvent]) -> list[SafetyCheck]:
    """The six safety checks for one allowed command."""
    svc = config.services[target.service]
    out: list[SafetyCheck] = []
    if target.action == "argocd_rollback":
        app, err = _safe(facts.app, target.name)
        if err or app is None:
            why = err or f"Argo CD app {target.name} not found"
            out.append(_check("target_exists", "unknown" if err else "fail", why))
            out += [_check(k, "unknown", "the application couldn't be read") for k in
                    ("history_exists", "auto_sync")]
            out.append(_migrations(change, None, target.service, changes))
        else:
            out.append(_check("target_exists", "pass", f"Argo CD app {app.name} ({app.sync_status}, "
                                                        f"{app.health_status})"))
            entry = app.entry(int(target.value or 0))
            out.append(_check("history_exists", "pass", f"history {entry.id} is revision {entry.revision}")
                       if entry else _check("history_exists", "fail", f"history id {target.value} isn't in the "
                                            f"app's history ({', '.join(str(h.id) for h in app.history) or 'empty'})"))
            if app.auto_sync:
                out.append(_check("auto_sync", "fail", f"Argo CD refuses a rollback while automated sync is enabled "
                                  f"on {app.name}{' (with self-heal)' if app.self_heal else ''}. Use the Git revert "
                                  "option instead. The kit never turns auto-sync off."))
            else:
                out.append(_check("auto_sync", "pass", f"automated sync is off for {app.name}"))
            out.append(_migrations(change, entry.deployed_at if entry else None, target.service, changes))
        out.append(_replicas(facts, svc, required=True))
        busy = []
        if app is not None and app.operation_phase == "Running":
            busy.append(f"Argo CD is already syncing {app.name}")
        for name in svc.deployments:
            dep, _ = _safe(facts.deployment, svc.namespace, name)
            if dep is not None and dep.rolling:
                busy.append(f"deployment {name} is mid-rollout ({dep.updated}/{dep.replicas} updated)")
        out.append(_check("rollout_in_progress", "fail", "; ".join(busy)) if busy else
                   _check("rollout_in_progress", "pass" if app is not None else "unknown",
                          "no sync or rollout running" if app is not None else "the application couldn't be read"))
        return out

    if target.kind == "deployment":
        dep, err = _safe(facts.deployment, target.namespace, target.name)
        if err or dep is None:
            out.append(_check("target_exists", "unknown" if err else "fail",
                              err or f"deployment {target.namespace}/{target.name} not found"))
            out += [_check(k, "unknown" if target.action == "rollout_undo" or k != "history_exists" else "n/a",
                           "the deployment couldn't be read") for k in ("history_exists", "auto_sync")]
            out.append(_migrations(change, None, target.service, changes) if target.action == "rollout_undo"
                       else _check("migrations", "n/a", "scaling doesn't change the version"))
            out += [_check("replicas", "unknown", "the deployment couldn't be read"),
                    _check("rollout_in_progress", "unknown", "the deployment couldn't be read")]
            return out
        out.append(_check("target_exists", "pass", f"deployment {dep.namespace}/{dep.name}, revision {dep.revision}, "
                                                    f"{dep.image or 'image unknown'}"))
        since = None
        if target.action == "rollout_undo":
            revs, rerr = _safe(facts.revisions, target.namespace, target.name)
            want = int(target.value) if target.value else None
            older = [r for r in (revs or []) if dep.revision is None or r.revision < dep.revision]
            pick = next((r for r in revs or [] if r.revision == want), None) if want else (older[-1] if older else None)
            if rerr:
                out.append(_check("history_exists", "unknown", rerr))
            elif pick is None:
                out.append(_check("history_exists", "fail", f"no {'revision ' + str(want) if want else 'earlier revision'}"
                                  f" kept for {dep.name} (have {', '.join(str(r.revision) for r in revs or []) or 'none'})"))
            else:
                out.append(_check("history_exists", "pass", f"revision {pick.revision} ({pick.image}) is kept"))
            since = change.timestamp if change else None
        else:
            out.append(_check("history_exists", "n/a", "scaling needs no history"))
        out.append(_managed(facts, dep.managed_by_app, f"deployment {dep.name}"))
        out.append(_migrations(change, since, target.service, changes) if target.action == "rollout_undo"
                   else _check("migrations", "n/a", "scaling doesn't change the version"))
        if target.action == "scale":
            out.append(_check("replicas", "pass" if dep.ready >= 1 else "warn",
                              f"{dep.ready}/{dep.replicas} ready now; scaling to {target.value}"))
        else:
            out.append(_replicas(facts, svc, required=True))
        out.append(_check("rollout_in_progress", "fail", f"deployment {dep.name} is mid-rollout "
                          f"({dep.updated}/{dep.replicas} updated, {dep.available} available)") if dep.rolling
                   else _check("rollout_in_progress", "pass", "no rollout running"))
        return out

    # Argo Rollouts abort
    ro, err = _safe(facts.rollout, target.namespace, target.name)
    if err or ro is None:
        out.append(_check("target_exists", "unknown" if err else "fail",
                          err or f"rollout {target.namespace}/{target.name} not found"))
        phase_check = _check("rollout_in_progress", "unknown", "the rollout couldn't be read")
    else:
        out.append(_check("target_exists", "pass", f"rollout {ro.namespace}/{ro.name} ({ro.phase})"))
        phase_check = (_check("rollout_in_progress", "pass", f"the canary is {ro.phase}: aborting returns all "
                              f"traffic to the stable version ({ro.stable_image})")
                       if ro.phase in ("Progressing", "Paused") else
                       _check("rollout_in_progress", "fail", f"nothing to abort: the rollout is {ro.phase}"))
    out += [_check("history_exists", "n/a", "abort returns to the stable version, no history needed"),
            _check("auto_sync", "pass", "an abort is a status change, which Argo CD self-heal doesn't revert"),
            _check("migrations", "n/a", "abort keeps the stable version that is already serving"),
            _replicas(facts, config.services[target.service], required=False), phase_check]
    return out


# --- options ------------------------------------------------------------------------------

def _rollback(bundle: EvidenceBundle, change: ChangeEvent, config: Config, facts: ClusterFacts,
              changes: list[ChangeEvent]) -> Option:
    effect, expected = _change_effect(bundle, change)
    base = {"id": f"rollback:{change.id}", "key": "rollback", "title": f"Roll back {change.id}",
            "change_id": change.id, "effect": effect, "expected_effect": expected}
    if change.kind == ChangeKind.TERRAFORM or change.source == "terraform":
        commit, ws = change.metadata.get("commit"), change.metadata.get("workspace")
        text = ("# Terraform is copy-only: the kit never runs it.\n"
                + (f"git revert --no-edit {commit}\n" if commit and SHA.match(commit) else "# revert the change in Git\n")
                + f"terraform {'-chdir=<' + ws + '> ' if ws else ''}plan   # review the plan\n"
                + f"terraform {'-chdir=<' + ws + '> ' if ws else ''}apply")
        return Option(**base, reason=f"Terraform change {change.diff_summary[:120]}", risk="medium",
                      risk_reason="infrastructure change: review the plan before applying", mode="copy", copy_text=text)
    if change.kind == ChangeKind.FEATURE_FLAG or change.source == "feature_flag":
        return Option(**base, reason="feature flags are turned off, not rolled back", risk="low", risk_reason="",
                      mode="unavailable", blocked=["use the Flag off option"])
    plan = plan_for_change(change, config)
    if plan.command is None:
        return Option(**base, reason=plan.reason, risk="medium", risk_reason="no allowed command",
                      mode="copy" if plan.copy_only else "unavailable", copy_text=plan.copy_only,
                      blocked=[] if plan.copy_only else [plan.reason])
    target = validate_command(plan.command, config)
    checks = checks_for(target, change, config, facts, changes)
    blocked = [f"{c.title}: {c.detail}" for c in checks if c.state == "fail"]
    return Option(**base, reason=plan.reason, risk="medium",
                  risk_reason="changes the running version directly; pods restart",
                  mode="execute", command=plan.command, checks=checks, blocked=blocked,
                  dry_run_supported=target.action == "rollout_undo", target=target.__dict__)


def _git_revert(bundle: EvidenceBundle, change: ChangeEvent, config: Config, *, demo: bool) -> Option:
    effect, expected = _change_effect(bundle, change)
    svc = config.service(change.service)
    sha = change.metadata.get("revision") or change.metadata.get("commit")
    base = {"id": f"git_revert:{change.id}", "key": "git_revert", "title": f"Git revert {change.id}",
            "change_id": change.id, "risk": "low",
            "risk_reason": "goes through review, CI and your normal GitOps sync",
            "effect": effect, "expected_effect": expected + " once merged and synced (slower than a rollback)"}
    if not sha or not SHA.match(sha):
        return Option(**base, reason="the change has no commit recorded (metadata 'revision' or 'commit')",
                      mode="unavailable", blocked=["no commit to revert"])
    if svc is None or not svc.git_repo:
        return Option(**base, reason=f"revert commit {sha}", mode="copy",
                      copy_text=f"git revert --no-edit {sha}\n# then open a pull request in the deploy repository",
                      blocked=[], recommend_reason=None)
    copy = f"git revert --no-edit {sha}\n# in {svc.git_repo}, on a new branch; then open a pull request"
    can_pr = demo or bool(config.github.url and config.github.token())
    return Option(**base, reason=f"revert commit {sha} in {svc.git_repo}", mode="draft_pr" if can_pr else "copy",
                  copy_text=copy, target={"repo": svc.git_repo, "sha": sha})


def _scale(bundle: EvidenceBundle, config: Config, facts: ClusterFacts, service: str,
           changes: list[ChangeEvent]) -> Option | None:
    svc = config.service(service)
    load = bundle.capacity.verdict if bundle.capacity else "unknown"
    saturated = FailureClass.SATURATION in _classes(bundle)
    base = {"id": f"scale:{service}", "key": "scale", "title": f"Scale up {service}", "risk": "low",
            "risk_reason": "adds pods of the same version; costs capacity"}
    if load in ("surge", "surge_and_fault"):
        effect, expected = "likely", "more replicas absorb the traffic surge"
    elif saturated:
        effect, expected = "possible", "more replicas relieve the saturation"
    else:
        effect, expected = "unlikely", ("errors aren't explained by load" if load in ("fault", "neither")
                                        else "load couldn't be measured")
    base.update(effect=effect, expected_effect=expected)
    if svc is None or not svc.deployments:
        return Option(**base, reason="no deployments listed for this service", mode="unavailable",
                      blocked=[f"list them under services.{service}.deployments"])
    name = svc.deployments[0]
    dep, err = _safe(facts.deployment, svc.namespace, name)
    if err or dep is None:
        return Option(**base, reason=f"current replicas of {name} unknown: {err or 'not found'}", mode="unavailable",
                      blocked=["the current replica count is needed to choose a target"])
    want = min(svc.scale.max_replicas, max(dep.replicas + 1, math.ceil(dep.replicas * 1.5)))
    if want <= dep.replicas:
        return Option(**base, reason=f"{name} already runs {dep.replicas} (the configured maximum is "
                      f"{svc.scale.max_replicas})", mode="unavailable", blocked=["already at the maximum"])
    cmd = f"kubectl scale deployment/{name} -n {svc.namespace} --replicas={want}"
    target = validate_command(cmd, config)
    checks = checks_for(target, None, config, facts, changes)
    return Option(**base, reason=f"{name}: {dep.replicas} -> {want} replicas (max {svc.scale.max_replicas})",
                  mode="execute", command=cmd, checks=checks, dry_run_supported=True, target=target.__dict__,
                  blocked=[f"{c.title}: {c.detail}" for c in checks if c.state == "fail"])


def _canary(bundle: EvidenceBundle, config: Config, facts: ClusterFacts, service: str,
            changes: list[ChangeEvent]) -> Option | None:
    svc = config.service(service)
    if svc is None or not svc.rollouts:
        return None
    name = svc.rollouts[0]
    cmd = f"kubectl argo rollouts abort {name} -n {svc.namespace}"
    target = validate_command(cmd, config)
    checks = checks_for(target, None, config, facts, changes)
    canary = FailureClass.CANARY in _classes(bundle)
    return Option(id=f"canary_abort:{service}", key="canary_abort", title=f"Abort the {name} canary",
                  reason=f"Argo Rollout {svc.namespace}/{name}", risk="low",
                  risk_reason="returns traffic to the version that was already serving",
                  effect="likely" if canary else "unlikely",
                  expected_effect="stops the canary that diverged from baseline" if canary
                  else "the canary signal didn't fire", mode="execute", command=cmd, checks=checks,
                  target=target.__dict__, blocked=[f"{c.title}: {c.detail}" for c in checks if c.state == "fail"])


def _flag(bundle: EvidenceBundle, target: ChangeEvent | None) -> Option | None:
    flags = [c.change for c in bundle.candidates if c.change.kind == ChangeKind.FEATURE_FLAG]
    flags += [c for c in bundle.later_changes if c.kind == ChangeKind.FEATURE_FLAG]
    if target is not None and target.kind == ChangeKind.FEATURE_FLAG:
        flags = [target] + [f for f in flags if f.id != target.id]
    if not flags:
        return None
    change = flags[0]
    effect, expected = _change_effect(bundle, change)
    flag = change.metadata.get("flag", change.id)
    return Option(id=f"flag_off:{change.id}", key="flag_off", title=f"Turn off flag {flag}", change_id=change.id,
                  reason=change.diff_summary[:160], risk="low", risk_reason="hides the feature; no deploy",
                  effect=effect, expected_effect=expected.replace("reverts", "turns off"), mode="copy",
                  copy_text=f"# Feature flags are copy-only: the kit never changes them.\n"
                            f"# In your feature-flag tool, set {flag} back to its previous state (off / 0%).")


def _failover(config: Config, service: str) -> Option:
    svc = config.service(service)
    base = {"id": f"failover:{service}", "key": "failover", "title": f"Fail over {service}", "risk": "high",
            "risk_reason": "moves all traffic to another site; that site must have capacity",
            "effect": "possible", "expected_effect": "moves users away from the fault; doesn't fix the cause"}
    if svc is None or not svc.failover:
        return Option(**base, reason="no failover procedure configured", mode="unavailable",
                      blocked=[f"describe it under services.{service}.failover"])
    return Option(**base, reason="configured failover procedure (always copy-only)", mode="copy",
                  copy_text="# Failover is copy-only: the kit never runs it.\n" + svc.failover)


def _wait(bundle: EvidenceBundle, service: str) -> Option:
    fired = _fired(bundle)
    return Option(id=f"wait:{service}", key="wait", title="Wait and watch",
                  reason="no change; watch the original signal" + (f" ({', '.join(fired)})" if fired else ""),
                  risk="medium" if fired else "low",
                  risk_reason="users stay affected while you wait" if fired else "nothing is failing in the evidence",
                  effect="none", expected_effect="nothing changes; recovery is watched", mode="watch")


def build_options(bundle: EvidenceBundle, config: Config, facts: ClusterFacts, *, changes: list[ChangeEvent],
                  change_id: str | None = None, demo: bool = False) -> list[Option]:
    """Every option for this incident, ranked safest first, with the recommendation marked.

    ``change_id`` picks the change to undo (default: the likely change).
    """
    service = bundle.incident.service
    change = _change(bundle, change_id or bundle.likely_change_id)
    opts: list[Option] = []
    if change is not None:
        opts += [_rollback(bundle, change, config, facts, changes), _git_revert(bundle, change, config, demo=demo)]
    else:
        why = (f"{bundle.verdict_text}: no change to undo. Pick one from the Changes list if you know better."
               if change_id is None else f"change {change_id!r} isn't part of this incident's evidence")
        opts += [Option(id="rollback:none", key="rollback", title="Roll back a change", reason=why, risk="medium",
                        risk_reason="", effect="none", expected_effect="", mode="unavailable", blocked=[why]),
                 Option(id="git_revert:none", key="git_revert", title="Git revert a change", reason=why, risk="low",
                        risk_reason="", effect="none", expected_effect="", mode="unavailable", blocked=[why])]
    for extra in (_scale(bundle, config, facts, service, changes), _canary(bundle, config, facts, service, changes),
                  _flag(bundle, change), _failover(config, service), _wait(bundle, service)):
        if extra is not None:
            opts.append(extra)
    order = {o.id: i for i, o in enumerate(opts)}
    opts.sort(key=lambda o: (0 if o.usable else 1 if o.mode != "unavailable" else 2,
                             RISK_RANK[o.risk], EFFECT_RANK[o.effect], order[o.id]))
    for i, o in enumerate(opts, 1):
        o.rank = i
    best = next((o for o in opts if o.usable and o.effect in ("likely", "possible")), None)
    if best is not None:
        best.recommended = True
        rollback = next((o for o in opts if o.key == "rollback"), None)
        if best.key == "git_revert" and rollback and any(c.key == "auto_sync" and c.state == "fail"
                                                          for c in rollback.checks):
            best.recommend_reason = ("Recommended instead of a rollback: the app has automated sync or self-heal, "
                                     "so Argo CD refuses the rollback or undoes a direct change. A revert in Git is "
                                     "what auto-sync will keep. The kit never turns auto-sync off.")
        else:
            best.recommend_reason = f"Safest option with a {best.effect} effect: {best.expected_effect}."
    return opts


# --- preview ------------------------------------------------------------------------------

def preview(option: Option, config: Config, facts: ClusterFacts) -> Preview:
    """Exact command, cluster context, current and target version. Raises ValueError if not executable."""
    if option.mode != "execute" or not option.command:
        raise ValueError(f"{option.title} isn't run by the kit ({option.mode})")
    target = validate_command(option.command, config)
    argv = execution_argv(shlex.split(option.command), config)
    context = (f"kube context {config.execution.kube_context}" if argv[0] == "kubectl"
               else f"Argo CD at {config.argocd.url.split('://', 1)[-1]}" if config.argocd.url
               else "Argo CD (argocd.url is not set)")
    current, tgt, stamp = "unknown", "unknown", ""
    if target.action == "argocd_rollback":
        app, err = _safe(facts.app, target.name)
        if app is not None:
            entry = app.entry(int(target.value or 0))
            current = f"history {app.current_id} (revision {app.current_revision})"
            tgt = f"history {target.value} (revision {entry.revision})" if entry else f"history {target.value} (missing)"
            stamp = f"{app.current_id}:{app.current_revision}:{app.operation_phase}:{app.auto_sync}"
        else:
            current = f"couldn't read: {err or 'not found'}"
        note = "argocd app rollback has no dry run; the preview shows the history entry it restores"
    elif target.kind == "deployment":
        dep, err = _safe(facts.deployment, target.namespace, target.name)
        if dep is not None:
            stamp = dep.resource_version
            if target.action == "scale":
                current, tgt = f"{dep.replicas} replicas ({dep.ready} ready)", f"{target.value} replicas"
            else:
                current = f"revision {dep.revision} ({dep.image})"
                revs, _ = _safe(facts.revisions, target.namespace, target.name)
                want = int(target.value) if target.value else None
                older = [r for r in revs or [] if dep.revision is None or r.revision < dep.revision]
                pick = next((r for r in revs or [] if r.revision == want), None) if want else (older[-1] if older else None)
                tgt = f"revision {pick.revision} ({pick.image})" if pick else "no earlier revision kept"
        else:
            current = f"couldn't read: {err or 'not found'}"
        note = "kubectl supports a server-side dry run (--dry-run=server)"
    else:
        ro, err = _safe(facts.rollout, target.namespace, target.name)
        if ro is not None:
            current, tgt, stamp = (f"{ro.phase}, canary {ro.canary_image or 'none'}",
                                   f"stable {ro.stable_image}", ro.resource_version)
        else:
            current = f"couldn't read: {err or 'not found'}"
        note = "kubectl argo rollouts abort has no dry run"
    raw = json.dumps([argv, context, current, tgt, stamp], sort_keys=True)
    return Preview(option_id=option.id, command=option.command, argv=argv, context=context, current=current,
                   target=tgt, dry_run_supported=option.dry_run_supported, dry_run_note=note,
                   target_hash=hashlib.sha256(raw.encode()).hexdigest()[:32], facts_label=facts.label)
