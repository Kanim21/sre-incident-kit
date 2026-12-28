"""Stage 3 - Mitigate: the Guarded Rollback Runner.

Maps the top-ranked change to an exact rollback command:

* an explicit ``rollback_command`` recorded with the change wins;
* Argo CD changes -> ``argocd app rollback <app> <previous_history_id>``;
* kubectl-managed Deployments -> ``kubectl rollout undo deployment/<name> -n <ns> [--to-revision=N]``.

Safety rails: dry-run is the default; running requires ``execute=True`` *and* an
interactive ``y`` answer; only ``argocd``/``kubectl`` binaries are allowed; commands run
without a shell. Every decision is appended to the incident JSON for Stage 4.
"""

from __future__ import annotations

import getpass
import shlex
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from sre_kit.models import ChangeEvent, EvidenceBundle, MitigationAction

ALLOWED_BINARIES = ("argocd", "kubectl")
_SHELL_META = (";", "&", "|", ">", "<", "`", "$(", "\n")


@dataclass(frozen=True)
class RollbackPlan:
    """What Stage 3 would do for one change."""

    change: ChangeEvent | None
    command: str | None
    reason: str

    @property
    def argv(self) -> list[str]:
        """The command split into argv (no shell)."""
        return shlex.split(self.command) if self.command else []


def validate_command(command: str) -> None:
    """Reject anything that is not a plain argocd/kubectl invocation."""
    if any(tok in command for tok in _SHELL_META):
        raise ValueError(f"refusing command with shell metacharacters: {command!r}")
    argv = shlex.split(command)
    if not argv or argv[0] not in ALLOWED_BINARIES:
        raise ValueError(f"refusing non-allowlisted binary: {argv[0] if argv else '(empty)'}")


def rollback_command(change: ChangeEvent) -> tuple[str | None, str]:
    """Derive the rollback command for a change, with an explanation."""
    md = change.metadata
    if change.rollback_command:
        return change.rollback_command, "rollback command recorded with the change event"
    if change.source == "argocd":
        app, prev = md.get("app"), md.get("previous_history_id")
        if app and prev:
            return f"argocd app rollback {shlex.quote(app)} {shlex.quote(prev)}", (
                f"Argo CD app {app}: roll back to history id {prev}"
            )
        return None, "Argo CD change is missing 'app' or 'previous_history_id' metadata"
    if change.source == "kubectl":
        name = md.get("deployment")
        if name:
            ns = md.get("namespace", "default")
            cmd = f"kubectl rollout undo deployment/{shlex.quote(name)} -n {shlex.quote(ns)}"
            prev = md.get("previous_revision")
            if prev:
                cmd += f" --to-revision={shlex.quote(prev)}"
            return cmd, f"kubectl Deployment {ns}/{name}: undo to previous ReplicaSet revision"
        return None, "kubectl change has no 'deployment' metadata (ConfigMaps need a manual revert)"
    return None, f"no automated rollback for {change.source} changes; revert it at the source"


def plan_rollback(bundle: EvidenceBundle, change_id: str | None = None) -> RollbackPlan:
    """Plan a rollback for ``change_id`` (default: the analysis culprit, else the top candidate)."""
    target_id = change_id or (bundle.analysis.culprit_change_id if bundle.analysis else None)
    cand = bundle.candidate(target_id) if target_id else bundle.top
    if cand is None:
        return RollbackPlan(None, None, f"change {target_id!r} is not a candidate" if target_id else "no candidates")
    command, reason = rollback_command(cand.change)
    if command:
        try:
            validate_command(command)
        except ValueError as exc:
            return RollbackPlan(cand.change, None, str(exc))
    return RollbackPlan(cand.change, command, reason)


def run_mitigation(
    bundle: EvidenceBundle,
    plan: RollbackPlan,
    *,
    execute: bool = False,
    confirm: Callable[[str], bool] | None = None,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] | None = None,
    save_to: Path | None = None,
) -> MitigationAction:
    """Dry-run or (with confirmation) execute ``plan``; log the action into ``bundle``.

    ``confirm`` receives the exact command and must return True to proceed; it is
    required when ``execute`` is True. ``runner`` is injectable for tests.
    """
    change_id = plan.change.id if plan.change else None
    operator = _operator()
    if plan.command is None:
        action = MitigationAction(change_id=change_id, command=None, mode="unavailable", output=plan.reason, operator=operator)
    elif not execute:
        action = MitigationAction(change_id=change_id, command=plan.command, mode="dry-run", output=plan.reason, operator=operator)
    elif confirm is None or not confirm(plan.command):
        action = MitigationAction(change_id=change_id, command=plan.command, mode="declined", operator=operator)
    else:
        run = runner or _subprocess_runner
        try:
            proc = run(plan.argv)
            output = (proc.stdout or "") + (proc.stderr or "")
            action = MitigationAction(
                change_id=change_id,
                command=plan.command,
                mode="executed" if proc.returncode == 0 else "failed",
                exit_code=proc.returncode,
                output=output[-4000:],
                operator=operator,
            )
        except OSError as exc:
            action = MitigationAction(change_id=change_id, command=plan.command, mode="failed", output=str(exc), operator=operator)
    bundle.mitigations.append(action)
    if save_to is not None:
        bundle.save(save_to)
    return action


def _subprocess_runner(argv: list[str]) -> subprocess.CompletedProcess[str]:
    validate_command(shlex.join(argv))
    return subprocess.run(argv, capture_output=True, text=True, timeout=300, check=False)  # noqa: S603


def _operator() -> str | None:
    try:
        return getpass.getuser()
    except (KeyError, OSError):
        return None
