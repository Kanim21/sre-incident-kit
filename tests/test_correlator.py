"""Stage 2: deterministic checks, scoring, and LLM fallback/validation."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import httpx
import pytest

from sre_kit.adapters.changes import ChangeStore
from sre_kit.demo import demo_alert, demo_metrics, demo_store
from sre_kit.llm import LLMClient, LLMConfig, is_read_only_command
from sre_kit.models import (
    AUTH_ERRORS,
    BASELINE_ERR,
    CANARY_ERR,
    CPU_RATIO,
    EDGE_ERRORS,
    MEM_RATIO,
    RPS,
    ChangeEvent,
    ChangeKind,
    FailureClass,
    MetricFrame,
)
from sre_kit.stages.s1_detect import parse_webhook
from sre_kit.stages.s2_triage import (
    TriageConfig,
    check_canary,
    check_http_spike,
    check_saturation,
    compute_windows,
    score_candidates,
    triage,
)


@pytest.fixture
def incident():
    return parse_webhook(demo_alert())[0]


def flat_frame(incident, overrides: dict[str, tuple[float, float]] | None = None) -> MetricFrame:
    """60 one-minute samples starting 45 min before the alert; onset 10 min before it."""
    start = incident.started_at - timedelta(minutes=45)
    onset_idx = 35
    base = {RPS: (100, 100), AUTH_ERRORS: (0.2, 0.2), EDGE_ERRORS: (0.1, 0.1), CPU_RATIO: (0.4, 0.4),
            MEM_RATIO: (0.5, 0.5), CANARY_ERR: (0.002, 0.002), BASELINE_ERR: (0.002, 0.002)}
    base.update(overrides or {})
    series = {k: [before if i < onset_idx else after for i in range(60)] for k, (before, after) in base.items()}
    return MetricFrame(service=incident.service, start=start, series=series)


def test_windows(incident) -> None:
    w = compute_windows(incident.started_at, TriageConfig())
    assert w.incident_start == incident.started_at - timedelta(minutes=10)
    assert w.baseline_end - w.baseline_start == timedelta(minutes=15)
    assert w.incident_end - w.incident_start == timedelta(minutes=20)
    with pytest.raises(ValueError):
        TriageConfig(context_minutes=45)


def test_http_spike_checks(incident) -> None:
    cfg = TriageConfig()
    w = compute_windows(incident.started_at, cfg)
    frame = flat_frame(incident, {AUTH_ERRORS: (0.2, 15.0)})
    auth = check_http_spike(frame, w, cfg, series=AUTH_ERRORS, name="a", failure_class=FailureClass.AUTH)
    edge = check_http_spike(frame, w, cfg, series=EDGE_ERRORS, name="e", failure_class=FailureClass.EDGE)
    assert auth.fired and not edge.fired
    # 3x but tiny absolute delta does not fire
    tiny = flat_frame(incident, {AUTH_ERRORS: (0.01, 0.05)})
    assert not check_http_spike(tiny, w, cfg, series=AUTH_ERRORS, name="a", failure_class=FailureClass.AUTH).fired


def test_saturation_is_traffic_adjusted(incident) -> None:
    cfg = TriageConfig()
    w = compute_windows(incident.started_at, cfg)
    assert check_saturation(flat_frame(incident, {MEM_RATIO: (0.6, 0.99)}), w, cfg).fired
    loaded = flat_frame(incident, {MEM_RATIO: (0.6, 0.99), RPS: (100, 140)})
    report = check_saturation(loaded, w, cfg)
    assert not report.fired and "explained by load" in report.detail
    assert not check_saturation(flat_frame(incident, {CPU_RATIO: (0.97, 0.97)}), w, cfg).fired  # no shift


def test_canary_divergence(incident) -> None:
    cfg = TriageConfig()
    w = compute_windows(incident.started_at, cfg)
    assert check_canary(flat_frame(incident, {CANARY_ERR: (0.002, 0.08), BASELINE_ERR: (0.002, 0.004)}), w, cfg).fired
    assert not check_canary(flat_frame(incident, {CANARY_ERR: (0.002, 0.009)}), w, cfg).fired


def _change(cid: str, minutes_before: float, kind: ChangeKind, service: str, diff: str, incident) -> ChangeEvent:
    return ChangeEvent(id=cid, timestamp=incident.started_at - timedelta(minutes=minutes_before),
                       source="manual", service=service, kind=kind, diff_summary=diff)


def test_class_match_beats_raw_proximity(incident) -> None:
    cfg = TriageConfig()
    w = compute_windows(incident.started_at, cfg)
    frame = flat_frame(incident, {AUTH_ERRORS: (0.2, 15.0)})
    from sre_kit.stages.s2_triage import run_checks

    signals = run_checks(frame, w, cfg)
    changes = [
        _change("flag", 2, ChangeKind.FEATURE_FLAG, "checkout", "flag x 0 -> 10%", incident),
        _change("secret", 12, ChangeKind.SECRET, "checkout", "rotate api key", incident),
        _change("old", 150, ChangeKind.SECRET, "checkout", "rotate other key", incident),  # outside lookback
        _change("future", -5, ChangeKind.SECRET, "checkout", "after alert", incident),
    ]
    ranked = score_candidates(changes, incident, signals, cfg)
    assert [c.change.id for c in ranked] == ["secret", "flag"]
    assert ranked[0].matched_class is FailureClass.AUTH
    assert ranked[0].score > ranked[1].score


def test_proximity_breaks_ties(incident) -> None:
    cfg = TriageConfig()
    changes = [
        _change("far", 60, ChangeKind.DEPLOY, "checkout", "deploy", incident),
        _change("near", 5, ChangeKind.DEPLOY, "checkout", "deploy", incident),
    ]
    ranked = score_candidates(changes, incident, [], cfg)
    assert ranked[0].change.id == "near"


def test_demo_end_to_end_ranks_secret_first(tmp_path: Path, incident) -> None:
    bundle = triage(incident, demo_metrics(), demo_store(tmp_path), llm=None)
    fired = {s.name for s in bundle.signals if s.fired}
    assert fired == {"http_401_403_spike"}
    assert bundle.top.change.id == "chg-checkout-payment-secret"
    assert bundle.analysis.culprit_change_id == "chg-checkout-payment-secret"
    assert bundle.analysis.failure_class is FailureClass.AUTH
    assert bundle.analysis.source == "deterministic"
    assert "chg-payments-retry-cfg" not in {c.change.id for c in bundle.candidates}  # outside lookback
    # bundle round-trips through JSON
    path = bundle.save(tmp_path)
    assert type(bundle).load(path).top.change.id == bundle.top.change.id


def test_llm_view_has_no_raw_series(tmp_path: Path, incident) -> None:
    bundle = triage(incident, demo_metrics(), demo_store(tmp_path))
    text = json.dumps(bundle.llm_view())
    assert "series" not in text and len(text) < 4000


def test_llm_offline_falls_back(tmp_path: Path, incident) -> None:
    llm = LLMClient(LLMConfig(base_url="http://127.0.0.1:9/v1", timeout=0.5))
    bundle = triage(incident, demo_metrics(), demo_store(tmp_path), llm=llm)
    assert bundle.analysis.source == "deterministic"
    assert bundle.analysis.notes and "LLM unavailable" in bundle.analysis.notes[0]


def _fake_llm(answer: dict) -> LLMClient:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert "series" not in body["messages"][1]["content"]
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(answer)}}]})

    return LLMClient(LLMConfig(), client=httpx.Client(transport=httpx.MockTransport(handler)))


def test_llm_answer_is_validated(tmp_path: Path, incident) -> None:
    good = _fake_llm({"culprit_change_id": "chg-checkout-payment-secret", "failure_class": "auth",
                      "confidence_rationale": "401s began right after the rotation.",
                      "next_verification_command": "kubectl rollout restart deploy/checkout"})
    bundle = triage(incident, demo_metrics(), demo_store(tmp_path), llm=good)
    assert bundle.analysis.source == "llm"
    assert "rollout restart" not in bundle.analysis.next_verification_command  # mutating command replaced
    assert any("not read-only" in n for n in bundle.analysis.notes)

    invented = _fake_llm({"culprit_change_id": "chg-made-up", "failure_class": "auth",
                          "confidence_rationale": "x", "next_verification_command": "kubectl get pods"})
    bundle = triage(incident, demo_metrics(), demo_store(tmp_path), llm=invented)
    assert bundle.analysis.source == "deterministic"
    assert "not a known candidate" in bundle.analysis.notes[0]


def test_read_only_command_guard() -> None:
    assert is_read_only_command("kubectl logs deploy/x -n y | grep 401 | tail -n 5")
    assert is_read_only_command("argocd app history checkout")
    assert not is_read_only_command("kubectl delete pod x")
    assert not is_read_only_command("kubectl get pods; rm -rf /")
    assert not is_read_only_command("kubectl get pods | sh")


def test_store_filters_by_time(tmp_path: Path, incident) -> None:
    store = ChangeStore(tmp_path / "c.db")
    store.add([_change("a", 30, ChangeKind.DEPLOY, "x", "d", incident)])
    assert store.between(incident.started_at - timedelta(hours=1), incident.started_at)[0].id == "a"
    assert store.between(incident.started_at, incident.started_at + timedelta(hours=1)) == []
