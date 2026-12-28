"""Stage 3 - Mitigate: the Guarded Rollback Runner.

Only these exact command forms can ever run, and every name in them must match the
configuration (``services.<name>.argocd_apps`` / ``deployments`` / ``rollouts`` /
``namespace`` / ``scale``):

* ``argocd app rollback <app> <history-id>``
* ``kubectl rollout undo deployment/<name> -n <ns> [--to-revision=N]``
* ``kubectl argo rollouts abort <name> -n <ns>``
* ``kubectl scale deployment/<name> -n <ns> --replicas=N`` within the configured limits

Any other command, including a rollback command recorded with a change, is display
(copy) only. A user-supplied ``--context`` is refused; when executing, the configured
``execution.kube_context`` is appended so a command never runs against whatever
context happens to be current.

Execution happens only when ``execution.enabled`` is true, the process is not in demo
mode, and a person confirms the exact command freshly. The default is a dry run.
Planning follows the deterministic verdict: with no likely change, nothing is
suggested unless a person picks a change.
"""

from __future__ import annotations

import getpass
import os
import re
import shlex
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from sre_kit.config import Config
from sre_kit.models import ChangeEvent, EvidenceBundle, MitigationAction

ALLOWED_BINARIES = ("argocd", "kubectl")
_SHELL_META = (";", "&", "|", ">", "<", "`", "$(", "\n", "\r")
_DIGITS = re.compile(r"^[0-9]{1,9}$")

Runner = Callable[[list[str]], subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class RollbackPlan:
    """What Stage 3 would do for one change."""

    change: ChangeEvent | None
    command: str | None
    reason: str
    #: a recorded command that is not an allowed form: shown for copying, never run
    copy_only: str | None = None

    @property
    def argv(self) -> list[str]:
        """The command split into argv (no shell)."""
        return shlex.split(self.command) if self.command else []


@dataclass(frozen=True)
class CommandTarget:
    """What an allowed command acts on (used for safety checks and approvals)."""

    action: str  # argocd_rollback | rollout_undo | rollouts_abort | scale
    service: str
    kind: str  # application | deployment | rollout
    name: str
    namespace: str | None
    value: str | None = None  # history id, revision or replica count


def validate_command(command: str, config: Config | None = None) -> CommandTarget:
    """Accept only the exact allowed forms with configured names; raise ValueError otherwise."""
    config = config or Config()
    if any(tok in command for tok in _SHELL_META):
        raise ValueError(f"refusing command with shell metacharacters: {command!r}")
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        raise ValueError(f"refusing unparseable command: {exc}") from exc
    if not argv or argv[0] not in ALLOWED_BINARIES:
        raise ValueError(f"refusing non-allowlisted binary: {argv[0] if argv else '(empty)'}")
    if any(a.startswith("--context") or a.startswith("--kubeconfig") or a.startswith("--server") for a in argv):
        raise ValueError("refusing a command that picks its own cluster; the configured execution.kube_context is used")

    if argv[0] == "argocd":
        if len(argv) != 5 or argv[1:3] != ["app", "rollback"]:
            raise ValueError("argocd: only 'argocd app rollback <app> <history-id>' is allowed")
        app, history = argv[3], argv[4]
        if not _DIGITS.match(history):
            raise ValueError(f"argocd: history id must be a number, got {history!r}")
        owner = config.owner_of_app(app)
        if owner is None:
            raise ValueError(f"argocd: app {app!r} is not listed under any service's argocd_apps")
        return CommandTarget("argocd_rollback", owner, "application", app, None, history)

    # kubectl
    if argv[1:3] == ["rollout", "undo"]:
        rest = argv[3:]
        revision = None
        if rest and rest[-1].startswith("--to-revision="):
            revision = rest.pop().split("=", 1)[1]
            if not _DIGITS.match(revision):
                raise ValueError(f"kubectl: --to-revision must be a number, got {revision!r}")
        if len(rest) != 3 or rest[1] != "-n" or not rest[0].startswith("deployment/"):
            raise ValueError("kubectl: only 'kubectl rollout undo deployment/<name> -n <ns> [--to-revision=N]' is allowed")
        name, ns = rest[0].split("/", 1)[1], rest[2]
        owner = config.owner_of_deployment(name, ns)
        if owner is None:
            raise ValueError(f"kubectl: deployment {ns}/{name} is not listed under any service")
        return CommandTarget("rollout_undo", owner, "deployment", name, ns, revision)

    if argv[1:4] == ["argo", "rollouts", "abort"]:
        rest = argv[4:]
        if len(rest) != 3 or rest[1] != "-n":
            raise ValueError("kubectl: only 'kubectl argo rollouts abort <name> -n <ns>' is allowed")
        name, ns = rest[0], rest[2]
        owner = config.owner_of_rollout(name, ns)
        if owner is None:
            raise ValueError(f"kubectl: rollout {ns}/{name} is not listed under any service's rollouts")
        return CommandTarget("rollouts_abort", owner, "rollout", name, ns)

    if argv[1:2] == ["scale"]:
        rest = argv[2:]
        if len(rest) != 4 or not rest[0].startswith("deployment/") or rest[1] != "-n" or not rest[3].startswith("--replicas="):
            raise ValueError("kubectl: only 'kubectl scale deployment/<name> -n <ns> --replicas=N' is allowed")
        name, ns, count = rest[0].split("/", 1)[1], rest[2], rest[3].split("=", 1)[1]
        if not _DIGITS.match(count):
            raise ValueError(f"kubectl: --replicas must be a number, got {count!r}")
        owner = config.owner_of_deployment(name, ns)
        if owner is None:
            raise ValueError(f"kubectl: deployment {ns}/{name} is not listed under any service")
        limits = config.services[owner].scale
        if not limits.min_replicas <= int(count) <= limits.max_replicas:
            raise ValueError(f"kubectl: replicas {count} is outside the configured limits "
                             f"{limits.min_replicas}-{limits.max_replicas} for {owner}")
        return CommandTarget("scale", owner, "deployment", name, ns, count)

    raise ValueError(f"kubectl: {' '.join(argv[1:3])!r} is not an allowed form")


def rollback_command(change: ChangeEvent) -> tuple[str | None, str]:
    """Derive a rollback command for a change from its metadata, with an explanation."""
    md = change.metadata
    if change.source == "argocd":
        app, prev = md.get("app"), md.get("previous_history_id")
        if app and prev:
            return f"argocd app rollback {app} {prev}", f"Argo CD app {app}: roll back to history id {prev}"
        return None, "Argo CD change is missing 'app' or 'previous_history_id' metadata"
    if change.source == "kubectl":
        name = md.get("deployment")
        if name:
            ns = md.get("namespace", "default")
            cmd = f"kubectl rollout undo deployment/{name} -n {ns}"
            prev = md.get("previous_revision")
            if prev:
                cmd += f" --to-revision={prev}"
            return cmd, f"kubectl Deployment {ns}/{name}: undo to previous ReplicaSet revision"
        return None, "kubectl change has no 'deployment' metadata (ConfigMaps need a manual revert)"
    return None, f"no automated rollback for {change.source} changes; revert it at the source"


def plan_for_change(change: ChangeEvent, config: Config | None = None) -> RollbackPlan:
    """The rollback plan for one change: an allowed command, or copy-only text, or nothing."""
    config = config or Config()
    problems: list[str] = []
    recorded = change.rollback_command
    if recorded:
        try:
            validate_command(recorded, config)
            return RollbackPlan(change, recorded, "rollback command recorded with the change event")
        except ValueError as exc:
            problems.append(f"recorded command refused: {exc}")
    derived, reason = rollback_command(change)
    if derived:
        try:
            validate_command(derived, config)
            return RollbackPlan(change, derived, reason, copy_only=recorded)
        except ValueError as exc:
            problems.append(f"derived command refused: {exc}")
    else:
        problems.append(reason)
    copy = recorded or derived
    note = "; ".join(problems)
    if copy:
        note += ". Shown for copying only; it will not be run."
    return RollbackPlan(change, None, note, copy_only=copy)


def plan_rollback(bundle: EvidenceBundle, change_id: str | None = None, *, config: Config | None = None) -> RollbackPlan:
    """Plan a rollback for ``change_id`` (default: the deterministic likely change)."""
    target_id = change_id or bundle.likely_change_id
    if target_id is None:
        why = "; ".join(bundle.verdict_reasons) or "no change met the evidence bar"
        return RollbackPlan(None, None, f"{bundle.verdict_text}: {why}. No rollback is suggested; "
                            "pick a change yourself if you know better.")
    cand = bundle.candidate(target_id)
    change = cand.change if cand else next((c for c in bundle.later_changes if c.id == target_id), None)
    if change is None:
        return RollbackPlan(None, None, f"change {target_id!r} is not part of this incident's evidence")
    return plan_for_change(change, config)


def execution_argv(argv: list[str], config: Config) -> list[str]:
    """The exact argv that will run: kubectl gets the configured context appended."""
    if argv and argv[0] == "kubectl":
        return [*argv, f"--context={config.execution.kube_context}"]
    return list(argv)


def execution_blockers(config: Config, *, demo: bool, command: str | None) -> list[str]:
    """Why execution is impossible right now (empty when it is allowed)."""
    blockers = []
    if demo:
        blockers.append("demo mode never executes anything")
    if not config.execution.enabled:
        blockers.append("execution is off (set execution.enabled: true in the config to allow it)")
    if command and command.startswith("kubectl") and not config.execution.kube_context:
        blockers.append("execution.kube_context is not set, so kubectl would use whatever context is current")
    if command and command.startswith("argocd") and not (config.argocd.url and config.argocd.token()):
        blockers.append("argocd needs argocd.url and the token environment variable")
    return blockers


def run_mitigation(
    bundle: EvidenceBundle,
    plan: RollbackPlan,
    *,
    execute: bool = False,
    confirm: Callable[[str], bool] | None = None,
    runner: Runner | None = None,
    store: object | None = None,
    config: Config | None = None,
    demo: bool = False,
    save_to: Path | None = None,
) -> MitigationAction:
    """Dry-run, or (when allowed and freshly confirmed) execute ``plan``; record the action.

    ``confirm`` receives the exact argv that would run and must return True. ``runner``
    is injectable for tests. The record goes to ``store`` (an IncidentStore) and the
    in-memory bundle.
    """
    config = config or Config()
    change_id = plan.change.id if plan.change else None
    operator = _operator()

    def record(action: MitigationAction) -> MitigationAction:
        bundle.mitigations.append(action)
        if store is not None:
            store.add_mitigation(bundle.incident.id, action)  # type: ignore[attr-defined]
            store.audit(f"mitigation.{action.mode}", "ok" if action.mode != "failed" else "error",  # type: ignore[attr-defined]
                        actor=operator, incident_id=bundle.incident.id, command=action.command, change_id=change_id)
        if save_to is not None:
            bundle.save(save_to)
        return action

    if plan.command is None:
        return record(MitigationAction(change_id=change_id, command=None, mode="unavailable",
                                       output=plan.reason + (f" Copy-only: {plan.copy_only}" if plan.copy_only else ""),
                                       operator=operator))
    try:
        validate_command(plan.command, config)
    except ValueError as exc:
        return record(MitigationAction(change_id=change_id, command=plan.command, mode="refused", output=str(exc),
                                       operator=operator))
    if not execute:
        return record(MitigationAction(change_id=change_id, command=plan.command, mode="dry-run", output=plan.reason,
                                       operator=operator))
    blockers = execution_blockers(config, demo=demo, command=plan.command)
    if blockers:
        return record(MitigationAction(change_id=change_id, command=plan.command, mode="refused",
                                       output="; ".join(blockers), operator=operator))
    argv = execution_argv(plan.argv, config)
    if confirm is None or not confirm(shlex.join(argv)):
        return record(MitigationAction(change_id=change_id, command=plan.command, mode="declined", operator=operator))
    run = runner or (lambda a: _subprocess_runner(a, config))
    try:
        proc = run(argv)
        output = (proc.stdout or "") + (proc.stderr or "")
        action = MitigationAction(change_id=change_id, command=shlex.join(argv),
                                  mode="executed" if proc.returncode == 0 else "failed",
                                  exit_code=proc.returncode, output=output[-4000:], operator=operator)
    except (OSError, subprocess.SubprocessError) as exc:
        action = MitigationAction(change_id=change_id, command=shlex.join(argv), mode="failed", output=str(exc),
                                  operator=operator)
    return record(action)


def _subprocess_runner(argv: list[str], config: Config) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if argv and argv[0] == "argocd":
        # credentials go through the environment, never argv (argv is visible in `ps`)
        env["ARGOCD_SERVER"] = (config.argocd.url or "").split("://", 1)[-1].rstrip("/")
        env["ARGOCD_AUTH_TOKEN"] = config.argocd.token() or ""
    return subprocess.run(argv, capture_output=True, text=True, timeout=config.execution.command_timeout_seconds,  # noqa: S603
                          check=False, env=env)


def _operator() -> str | None:
    try:
        return getpass.getuser()
    except (KeyError, OSError):
        return None
