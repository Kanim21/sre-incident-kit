"""Phase 1: failures reproduced against the original code. Each test pins one fix."""

from __future__ import annotations

import copy
import subprocess
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from sre_kit.adapters.changes import ChangeStore
from sre_kit.adapters.prometheus import FixtureMetricsSource
from sre_kit.cli import app
from sre_kit.config import AlertMappingConfig, Config
from sre_kit.demo import demo_alert, demo_config, demo_metrics, demo_store
from sre_kit.models import AUTH_ERRORS, RPS, ChangeEvent, ChangeKind, FailureClass, MetricFrame, Severity
from sre_kit.stages.s1_detect import classify, handle_webhook, ingest_webhook, parse_webhook, triage_incident
from sre_kit.stages.s2_triage import TriageConfig, check_http_spike, compute_windows, triage
from sre_kit.stages.s3_mitigate import plan_rollback, run_mitigation, validate_command
from sre_kit.store import IncidentStore


@pytest.fixture
def store(tmp_path: Path):
    s = IncidentStore(tmp_path / "incidents.db")
    yield s
    s.close()


@pytest.fixture
def changes(tmp_path: Path):
    s = demo_store(tmp_path)
    yield s
    s.close()


class DeadPrometheus:
    """A metrics source whose server is down."""

    def fetch(self, *args: object, **kwargs: object) -> MetricFrame:
        raise httpx.ConnectError("[Errno 61] Connection refused")


def _never(argv: list[str]) -> subprocess.CompletedProcess[str]:
    raise AssertionError(f"runner must not be called: {argv}")


# 1. A repeated webhook must not erase the mitigation log ---------------------------------

def test_repeated_webhook_keeps_mitigation_history(store: IncidentStore, changes: ChangeStore) -> None:
    cfg = demo_config()
    [bundle] = handle_webhook(demo_alert(), demo_metrics(), changes, store, config=cfg)
    inc_id = bundle.incident.id
    run_mitigation(bundle, plan_rollback(bundle, config=cfg), store=store, config=cfg)  # dry-run, recorded
    assert [m.mode for m in store.mitigations(inc_id)] == ["dry-run"]

    assert handle_webhook(demo_alert(), demo_metrics(), changes, store, config=cfg) == []  # not re-triaged
    assert [r.id for r in store.list_incidents()] == [inc_id]
    assert [m.mode for m in store.mitigations(inc_id)] == ["dry-run"]
    [alert] = store.alerts(inc_id)
    assert alert.receive_count == 2
    assert len(store.evidence_history(inc_id)) == 1


# 2. An incident must survive a Prometheus outage -----------------------------------------

def test_incident_saved_when_prometheus_is_down(store: IncidentStore, changes: ChangeStore) -> None:
    cfg = demo_config()
    handle_webhook(demo_alert(), DeadPrometheus(), changes, store, config=cfg)
    [rec] = store.list_incidents()
    assert rec.triage_status == "incomplete"
    assert "Prometheus" in (rec.triage_error or "")
    evidence = store.latest_evidence(rec.id)
    assert evidence is not None and all(s.state == "unknown" for s in evidence.signals)
    assert evidence.likely_change_id is None
    assert any("Triage incomplete" in e.text for e in store.timeline(rec.id))

    retried = triage_incident(store, rec.id, demo_metrics(), changes, config=cfg)  # Prometheus is back
    assert store.get_incident(rec.id).triage_status == "complete"
    assert retried.likely_change_id == "chg-checkout-payment-secret"


def test_incident_saved_when_triage_crashes(store: IncidentStore) -> None:
    class BrokenChanges:
        def between(self, *args: object) -> list[ChangeEvent]:
            raise RuntimeError("database disk image is malformed")

    handle_webhook(demo_alert(), demo_metrics(), BrokenChanges(), store, config=demo_config())  # type: ignore[arg-type]
    [rec] = store.list_incidents()
    assert rec.triage_status == "incomplete" and "malformed" in (rec.triage_error or "")


# 3. Missing metrics are unknown, never quiet --------------------------------------------

def test_missing_metrics_are_unknown(changes: ChangeStore) -> None:
    [inc] = parse_webhook(demo_alert())
    empty = FixtureMetricsSource(MetricFrame(service="checkout", start=inc.started_at - timedelta(hours=1), series={}))
    bundle = triage(inc, empty, changes)
    view = bundle.llm_view()
    assert view["signals_quiet"] == [] and view["signals_fired"] == []
    assert {s["check"] for s in view["signals_unknown"]} == {s.name for s in bundle.signals}
    assert all(s.state == "unknown" and s.detail for s in bundle.signals)


# 4. No culprit without evidence ----------------------------------------------------------

def test_no_culprit_when_no_signal_fired(changes: ChangeStore) -> None:
    [inc] = parse_webhook(demo_alert())
    frame = demo_metrics().frame.model_copy(deep=True)
    frame.series[AUTH_ERRORS] = [0.2] * len(frame.series[AUTH_ERRORS])  # no spike
    bundle = triage(inc, FixtureMetricsSource(frame), changes)
    assert not [s for s in bundle.signals if s.fired]
    assert bundle.candidates  # changes are still listed
    assert bundle.likely_change_id is None and bundle.analysis.culprit_change_id is None
    plan = plan_rollback(bundle, config=demo_config())
    assert plan.command is None and "No likely change found" in plan.reason


def test_no_culprit_when_change_type_does_not_match(tmp_path: Path) -> None:
    [inc] = parse_webhook(demo_alert())
    with ChangeStore(tmp_path / "c.db") as store:
        store.add([ChangeEvent(id="flag", timestamp=inc.started_at - timedelta(minutes=9), source="feature_flag",
                               service="checkout", kind=ChangeKind.FEATURE_FLAG, diff_summary="flag x 0 -> 10%")])
        bundle = triage(inc, demo_metrics(), store)
    assert any(s.fired for s in bundle.signals)
    assert bundle.likely_change_id is None


# 5. A brand-new error series counts as zero when traffic is present ----------------------

def test_new_error_series_is_zero_when_traffic_present() -> None:
    [inc] = parse_webhook(demo_alert())
    cfg = TriageConfig()
    w = compute_windows(inc.started_at, cfg)
    start, n, onset = inc.started_at - timedelta(minutes=45), 60, 35
    errors: list[float | None] = [None] * onset + [15.0] * (n - onset)
    with_traffic = MetricFrame(service="checkout", start=start, series={RPS: [100.0] * n, AUTH_ERRORS: errors})
    report = check_http_spike(with_traffic, w, cfg, series=AUTH_ERRORS, name="a", failure_class=FailureClass.AUTH)
    assert report.state == "fired" and report.baseline == 0

    no_traffic = MetricFrame(service="checkout", start=start, series={AUTH_ERRORS: errors})
    report = check_http_spike(no_traffic, w, cfg, series=AUTH_ERRORS, name="a", failure_class=FailureClass.AUTH)
    assert report.state == "unknown"


# 6. Destructive commands never pass validation -------------------------------------------

@pytest.mark.parametrize("bad", [
    "kubectl delete ns prod",
    "argocd app delete checkout",
    "kubectl scale deployment/checkout -n shop --replicas=0",
    "kubectl scale deployment/checkout -n shop --replicas=500",
    "kubectl rollout undo deployment/not-configured -n shop",
    "kubectl rollout undo deployment/checkout -n kube-system",
    "argocd app rollback not-configured 3",
    "argocd app rollback checkout latest",
    "argocd app rollback checkout 3 --prune",
    "kubectl rollout undo deployment/checkout -n shop --context=some-other-cluster",
    "kubectl apply -f evil.yaml",
])
def test_destructive_commands_are_rejected(bad: str) -> None:
    with pytest.raises(ValueError):
        validate_command(bad, demo_config())


def test_exact_forms_with_configured_names_pass() -> None:
    cfg = demo_config()
    validate_command("argocd app rollback checkout-secrets 40", cfg)
    validate_command("kubectl rollout undo deployment/checkout -n shop", cfg)
    validate_command("kubectl rollout undo deployment/checkout -n shop --to-revision=3", cfg)
    validate_command("kubectl scale deployment/checkout -n shop --replicas=4", cfg)
    with pytest.raises(ValueError):  # nothing is executable without configured names
        validate_command("argocd app rollback checkout-secrets 40", Config())


def test_recorded_rollback_text_is_display_only(tmp_path: Path) -> None:
    [inc] = parse_webhook(demo_alert())
    with ChangeStore(tmp_path / "c.db") as store:
        store.add([ChangeEvent(id="grafana-1", timestamp=inc.started_at - timedelta(minutes=9), source="grafana",
                               service="checkout", kind=ChangeKind.SECRET, diff_summary="rotate api key",
                               rollback_command="kubectl delete ns shop")])
        bundle = triage(inc, demo_metrics(), store)
    plan = plan_rollback(bundle, config=demo_config())
    assert plan.change and plan.change.id == "grafana-1"
    assert plan.command is None and plan.copy_only == "kubectl delete ns shop"
    action = run_mitigation(bundle, plan, execute=True, confirm=lambda c: True, runner=_never)
    assert action.mode == "unavailable"


# 7. Alerts without a service label are mapped, or become "Unmapped" ----------------------

def _omni_obs_payload() -> dict:
    base = demo_alert()["alerts"][0]
    mapped = copy.deepcopy(base)
    mapped["labels"] = {"alertname": "SLOBurnRateFast", "slo": "checkout-availability", "severity": "page"}
    mapped["fingerprint"] = "aaa1"
    stray = copy.deepcopy(base)
    stray["labels"] = {"alertname": "SLOBurnRateFast", "slo": "mystery-slo", "severity": "page"}
    stray["fingerprint"] = "bbb2"
    return {"version": "4", "status": "firing", "alerts": [mapped, stray]}


def test_alerts_without_service_label_are_mapped_or_unmapped(store: IncidentStore) -> None:
    cfg = Config(alert_mapping=AlertMappingConfig(label_map={"slo": {"checkout-*": "checkout"}}))
    incidents = parse_webhook(_omni_obs_payload(), config=cfg)
    assert sorted(i.service for i in incidents) == ["checkout", "unmapped"]
    assert [i.unmapped for i in incidents if i.service == "unmapped"] == [True]
    result = ingest_webhook(_omni_obs_payload(), store, config=cfg)
    assert len(result.created) == 2
    unmapped = next(r for r in store.list_incidents() if r.incident.unmapped)
    assert unmapped.triage_status == "incomplete" and "service" in (unmapped.triage_error or "")


# 8. Resolved alerts are recorded, and a person closes the incident ------------------------

def test_resolved_alert_is_recorded(store: IncidentStore, changes: ChangeStore) -> None:
    cfg = demo_config()
    [bundle] = handle_webhook(demo_alert(), demo_metrics(), changes, store, config=cfg)
    resolved = demo_alert()
    resolved["status"] = "resolved"
    resolved["alerts"][0]["status"] = "resolved"
    resolved["alerts"][0]["endsAt"] = "2026-11-17T14:40:00Z"
    ingest_webhook(resolved, store, config=cfg)
    rec = store.get_incident(bundle.incident.id)
    assert rec.alert_cleared and rec.status == "open"
    assert any(e.kind == "alert_resolved" for e in store.timeline(rec.id))


# 9. The webhook must not be exposed without a token ---------------------------------------

def test_serve_refuses_public_bind_without_token(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    calls: list[dict] = []
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: calls.append(k))
    for var in ("SRE_KIT_WEBHOOK_TOKEN", "SRE_KIT_DASHBOARD_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    runner = CliRunner()
    result = runner.invoke(app, ["serve", "--host", "0.0.0.0"])
    assert result.exit_code == 2 and calls == []
    assert runner.invoke(app, ["serve"]).exit_code == 0 and len(calls) == 1  # localhost is fine
    monkeypatch.setenv("SRE_KIT_WEBHOOK_TOKEN", "w-token")
    monkeypatch.setenv("SRE_KIT_DASHBOARD_TOKEN", "d-token")
    assert runner.invoke(app, ["serve", "--host", "0.0.0.0"]).exit_code == 0 and len(calls) == 2


# Severity: the label wins, the computed burn-rate class is kept beside it -------------------

def test_severity_label_wins_and_computed_class_is_kept() -> None:
    payload = demo_alert()
    payload["commonLabels"] = {}
    labels = payload["alerts"][0]["labels"]
    labels.update(burn_rate="6", long_window="6h", short_window="30m", severity="ticket")
    [inc] = parse_webhook(payload)
    assert inc.severity is Severity.TICKET and inc.computed_severity is Severity.PAGE
    assert classify(6.0, None) is Severity.PAGE  # SRE Workbook: 6x over 6h/30m pages
    assert classify(1.0, None) is Severity.TICKET  # 1x over 3d/6h opens a ticket
    assert classify(0.5, None) is Severity.INFO


# -- items 10, 14 and the argo rollouts form ---------------------------------------------


def test_burn_rate_from_text_never_lowers_the_severity_label() -> None:
    from sre_kit.models import Severity
    from sre_kit.stages.s1_detect import parse_burn_rate

    payload = {"status": "firing", "alerts": [{
        "status": "firing", "startsAt": "2026-11-17T14:05:00Z",
        "labels": {"alertname": "CheckoutErrorBudgetBurn", "service": "checkout", "severity": "page"},
        "annotations": {"summary": "burning at 1x"},
    }]}
    [inc] = parse_webhook(payload)
    assert inc.burn_rate == 1.0 and inc.severity is Severity.PAGE and inc.computed_severity is Severity.TICKET
    # not a burn-rate alert: "30x" in the text is not a burn rate
    assert parse_burn_rate({"alertname": "PodRestarts"}, {"summary": "restarted 30x today"}) is None


def test_argo_rollouts_abort_needs_a_configured_rollout() -> None:
    from sre_kit.config import ServiceConfig

    cfg = Config(services={"search": ServiceConfig(namespace="shop", rollouts=["search"])})
    validate_command("kubectl argo rollouts abort search -n shop", cfg)
    for bad in ("kubectl argo rollouts abort other -n shop", "kubectl argo rollouts abort search -n prod",
                "kubectl argo rollouts promote search -n shop", "kubectl argo rollouts abort search -n shop --context=x"):
        with pytest.raises(ValueError):
            validate_command(bad, cfg)


def test_scanner_reads_rules_embedded_in_configmaps(tmp_path: Path) -> None:
    from sre_kit.stages.s5_prevent import scan

    (tmp_path / "rules-cm.yaml").write_text("""apiVersion: v1
kind: ConfigMap
metadata:
  name: thanos-ruler-rules
data:
  slo.yml: |
    groups:
      - name: slo
        rules:
          - alert: QuerySuccessRateLow
            expr: sum(rate(http_requests_total{job="thanos-query",code!~"5.."}[5m])) < 0.99
            labels:
              severity: page
          - alert: QueryLatencyP99High
            expr: histogram_quantile(0.99, rate(http_request_duration_seconds_bucket{job="thanos-query"}[5m])) > 2
            annotations:
              runbook_url: https://runbooks.example.internal/thanos
""")
    findings = [f for f in scan(tmp_path) if f.rule == "missing-runbook"]
    assert len(findings) == 1
    f = findings[0]
    assert "QuerySuccessRateLow" in f.resource and "ConfigMap/thanos-ruler-rules[slo.yml]" in f.resource
    assert f.line == 10  # the "- alert:" line in the outer file
