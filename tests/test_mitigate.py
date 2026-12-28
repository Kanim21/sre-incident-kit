"""Stage 3: rollback mapping and the dry-run / confirmation guard."""

from __future__ import annotations

import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sre_kit.demo import demo_alert, demo_metrics, demo_store
from sre_kit.models import ChangeEvent, ChangeKind, EvidenceBundle
from sre_kit.stages.s1_detect import parse_webhook
from sre_kit.stages.s2_triage import triage
from sre_kit.stages.s3_mitigate import plan_rollback, rollback_command, run_mitigation, validate_command

T = datetime(2026, 12, 28, 14, 0, tzinfo=timezone.utc)


@pytest.fixture
def bundle(tmp_path: Path) -> EvidenceBundle:
    return triage(parse_webhook(demo_alert())[0], demo_metrics(), demo_store(tmp_path))


def _ev(source: str, **md: str) -> ChangeEvent:
    return ChangeEvent(id="c", timestamp=T, source=source, service="s", kind=ChangeKind.DEPLOY, diff_summary="d", metadata=md)


def test_command_mapping() -> None:
    assert rollback_command(_ev("argocd", app="checkout", previous_history_id="56"))[0] == "argocd app rollback checkout 56"
    assert rollback_command(_ev("kubectl", deployment="catalog", namespace="shop", previous_revision="13"))[0] == (
        "kubectl rollout undo deployment/catalog -n shop --to-revision=13"
    )
    assert rollback_command(_ev("kubectl", deployment="catalog"))[0] == "kubectl rollout undo deployment/catalog -n default"
    assert rollback_command(_ev("feature_flag"))[0] is None
    assert rollback_command(_ev("argocd", app="x"))[0] is None  # no previous history id


def test_command_allowlist() -> None:
    validate_command("argocd app rollback checkout 56")
    for bad in ("rm -rf /", "kubectl get pods; rm -rf /", "kubectl delete ns x && true", "argocd $(whoami)"):
        with pytest.raises(ValueError):
            validate_command(bad)


def test_demo_plan_targets_secret_rollback(bundle: EvidenceBundle) -> None:
    plan = plan_rollback(bundle)
    assert plan.change.id == "chg-checkout-payment-secret"
    assert plan.command == "argocd app rollback checkout-secrets 40"


def test_dry_run_is_default_and_never_runs(bundle: EvidenceBundle, tmp_path: Path) -> None:
    def boom(argv: list[str]) -> subprocess.CompletedProcess[str]:
        raise AssertionError("runner must not be called")

    action = run_mitigation(bundle, plan_rollback(bundle), runner=boom, save_to=tmp_path)
    assert action.mode == "dry-run"
    saved = EvidenceBundle.load(tmp_path / f"{bundle.incident.id}.json")
    assert saved.mitigations[-1].mode == "dry-run"


def test_execute_requires_confirmation(bundle: EvidenceBundle) -> None:
    calls: list[list[str]] = []

    def runner(argv: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout="rolled back\n", stderr="")

    plan = plan_rollback(bundle)
    assert run_mitigation(bundle, plan, execute=True, runner=runner).mode == "declined"  # no confirm callback
    assert run_mitigation(bundle, plan, execute=True, confirm=lambda c: False, runner=runner).mode == "declined"
    assert calls == []
    action = run_mitigation(bundle, plan, execute=True, confirm=lambda c: True, runner=runner)
    assert action.mode == "executed" and action.exit_code == 0
    assert calls == [["argocd", "app", "rollback", "checkout-secrets", "40"]]
    assert [m.mode for m in bundle.mitigations] == ["declined", "declined", "executed"]


def test_failed_and_unavailable(bundle: EvidenceBundle) -> None:
    plan = plan_rollback(bundle)
    fail = run_mitigation(bundle, plan, execute=True, confirm=lambda c: True,
                          runner=lambda a: subprocess.CompletedProcess(a, 20, stdout="", stderr="permission denied"))
    assert fail.mode == "failed" and fail.exit_code == 20
    flag_plan = plan_rollback(bundle, "chg-checkout-recs-flag")
    assert flag_plan.command is None
    assert run_mitigation(bundle, flag_plan, execute=True, confirm=lambda c: True).mode == "unavailable"
    assert plan_rollback(bundle, "does-not-exist").change is None
