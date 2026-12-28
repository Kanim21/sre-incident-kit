"""Stage 3: rollback mapping and the dry-run / execution / confirmation guards."""

from __future__ import annotations

import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sre_kit.config import Config
from sre_kit.demo import demo_alert, demo_config, demo_metrics, demo_store
from sre_kit.models import ChangeEvent, ChangeKind, EvidenceBundle
from sre_kit.stages.s1_detect import parse_webhook
from sre_kit.stages.s2_triage import triage
from sre_kit.stages.s3_mitigate import plan_rollback, rollback_command, run_mitigation, validate_command
from sre_kit.store import IncidentStore

T = datetime(2026, 12, 28, 14, 0, tzinfo=timezone.utc)


@pytest.fixture
def bundle(tmp_path: Path) -> EvidenceBundle:
    return triage(parse_webhook(demo_alert(), config=demo_config())[0], demo_metrics(), demo_store(tmp_path))


@pytest.fixture
def exec_config(monkeypatch: pytest.MonkeyPatch) -> Config:
    """Demo names, with execution switched on (only ever used with a fake runner)."""
    monkeypatch.setenv("SRE_KIT_ARGOCD_TOKEN", "test-token")
    cfg = demo_config().model_copy(deep=True)
    cfg.execution.enabled = True
    cfg.execution.kube_context = "kind-test"
    cfg.argocd.url = "https://argocd.invalid"
    return cfg


def _ev(source: str, **md: str) -> ChangeEvent:
    return ChangeEvent(id="c", timestamp=T, source=source, service="s", kind=ChangeKind.DEPLOY, diff_summary="d", metadata=md)


def _ok(calls: list[list[str]]):
    def runner(argv: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout="rolled back\n", stderr="")
    return runner


def test_command_mapping() -> None:
    assert rollback_command(_ev("argocd", app="checkout", previous_history_id="56"))[0] == "argocd app rollback checkout 56"
    assert rollback_command(_ev("kubectl", deployment="catalog", namespace="shop", previous_revision="13"))[0] == (
        "kubectl rollout undo deployment/catalog -n shop --to-revision=13"
    )
    assert rollback_command(_ev("kubectl", deployment="catalog"))[0] == "kubectl rollout undo deployment/catalog -n default"
    assert rollback_command(_ev("feature_flag"))[0] is None
    assert rollback_command(_ev("argocd", app="x"))[0] is None  # no previous history id


def test_command_allowlist() -> None:
    cfg = demo_config()
    validate_command("argocd app rollback checkout 56", cfg)
    for bad in ("rm -rf /", "kubectl get pods; rm -rf /", "kubectl delete ns x && true", "argocd $(whoami)"):
        with pytest.raises(ValueError):
            validate_command(bad, cfg)


def test_demo_plan_targets_secret_rollback(bundle: EvidenceBundle) -> None:
    plan = plan_rollback(bundle, config=demo_config())
    assert plan.change.id == "chg-checkout-payment-secret"
    assert plan.command == "argocd app rollback checkout-secrets 40"


def test_dry_run_is_default_and_never_runs(bundle: EvidenceBundle, tmp_path: Path, exec_config: Config) -> None:
    def boom(argv: list[str]) -> subprocess.CompletedProcess[str]:
        raise AssertionError("runner must not be called")

    store = IncidentStore(tmp_path / "i.db")
    store.create_incident(bundle.incident)
    action = run_mitigation(bundle, plan_rollback(bundle, config=exec_config), runner=boom, store=store, config=exec_config)
    assert action.mode == "dry-run"
    assert store.mitigations(bundle.incident.id)[-1].mode == "dry-run"
    assert store.audit_entries(bundle.incident.id)[-1].action == "mitigation.dry-run"


def test_execute_requires_confirmation(bundle: EvidenceBundle, exec_config: Config) -> None:
    calls: list[list[str]] = []
    plan = plan_rollback(bundle, config=exec_config)
    assert run_mitigation(bundle, plan, execute=True, runner=_ok(calls), config=exec_config).mode == "declined"
    assert run_mitigation(bundle, plan, execute=True, confirm=lambda c: False, runner=_ok(calls),
                          config=exec_config).mode == "declined"
    assert calls == []
    action = run_mitigation(bundle, plan, execute=True, confirm=lambda c: True, runner=_ok(calls), config=exec_config)
    assert action.mode == "executed" and action.exit_code == 0
    assert calls == [["argocd", "app", "rollback", "checkout-secrets", "40"]]
    assert [m.mode for m in bundle.mitigations] == ["declined", "declined", "executed"]


def test_execution_is_off_by_default_and_never_in_demo(bundle: EvidenceBundle, exec_config: Config) -> None:
    calls: list[list[str]] = []
    plan = plan_rollback(bundle, config=exec_config)
    off = run_mitigation(bundle, plan, execute=True, confirm=lambda c: True, runner=_ok(calls), config=demo_config())
    assert off.mode == "refused" and "execution is off" in (off.output or "")
    demo = run_mitigation(bundle, plan, execute=True, confirm=lambda c: True, runner=_ok(calls), config=exec_config,
                          demo=True)
    assert demo.mode == "refused" and "demo mode" in (demo.output or "")
    assert calls == []


def test_kubectl_runs_only_against_the_configured_context(exec_config: Config) -> None:
    calls: list[list[str]] = []
    change = ChangeEvent(id="k", timestamp=T, source="kubectl", service="checkout", kind=ChangeKind.DEPLOY,
                         diff_summary="image bump", metadata={"deployment": "checkout", "namespace": "shop",
                                                               "previous_revision": "7"})
    from sre_kit.models import AnalysisWindows, Incident, Severity
    from sre_kit.stages.s3_mitigate import plan_for_change

    inc = Incident(id="i", service="checkout", namespace="shop", alertname="a", severity=Severity.PAGE, started_at=T)
    b = EvidenceBundle(incident=inc, windows=AnalysisWindows(baseline_start=T, baseline_end=T, incident_start=T,
                                                             incident_end=T), signals=[], candidates=[])
    seen: list[str] = []
    action = run_mitigation(b, plan_for_change(change, exec_config), execute=True,
                            confirm=lambda c: seen.append(c) or True, runner=_ok(calls), config=exec_config)
    assert action.mode == "executed"
    assert calls == [["kubectl", "rollout", "undo", "deployment/checkout", "-n", "shop", "--to-revision=7",
                      "--context=kind-test"]]
    assert seen == ["kubectl rollout undo deployment/checkout -n shop --to-revision=7 --context=kind-test"]


def test_failed_and_unavailable(bundle: EvidenceBundle, exec_config: Config) -> None:
    plan = plan_rollback(bundle, config=exec_config)
    fail = run_mitigation(bundle, plan, execute=True, confirm=lambda c: True, config=exec_config,
                          runner=lambda a: subprocess.CompletedProcess(a, 20, stdout="", stderr="permission denied"))
    assert fail.mode == "failed" and fail.exit_code == 20
    flag_plan = plan_rollback(bundle, "chg-checkout-recs-flag", config=exec_config)
    assert flag_plan.command is None
    assert run_mitigation(bundle, flag_plan, execute=True, confirm=lambda c: True, config=exec_config).mode == "unavailable"
    assert plan_rollback(bundle, "does-not-exist", config=exec_config).change is None
