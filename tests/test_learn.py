"""Stage 4: postmortem rendering from saved evidence."""

from __future__ import annotations

import subprocess
from datetime import timedelta
from pathlib import Path

import pytest

from sre_kit.config import Config
from sre_kit.demo import demo_alert, demo_config, demo_metrics, demo_store
from sre_kit.models import EvidenceBundle, MitigationAction
from sre_kit.stages.s1_detect import parse_webhook
from sre_kit.stages.s2_triage import triage
from sre_kit.stages.s3_mitigate import plan_rollback, run_mitigation
from sre_kit.stages.s4_learn import next_adr_number, render_postmortem, write_postmortem


@pytest.fixture
def exec_config(monkeypatch: pytest.MonkeyPatch) -> Config:
    monkeypatch.setenv("SRE_KIT_ARGOCD_TOKEN", "test-token")
    cfg = demo_config().model_copy(deep=True)
    cfg.execution.enabled = True
    cfg.execution.kube_context = "kind-test"
    cfg.argocd.url = "https://argocd.invalid"
    return cfg


def _bundle(tmp_path: Path) -> EvidenceBundle:
    return triage(parse_webhook(demo_alert(), config=demo_config())[0], demo_metrics(), demo_store(tmp_path))


def _executed(tmp_path: Path, cfg: Config) -> EvidenceBundle:
    bundle = _bundle(tmp_path)
    run_mitigation(bundle, plan_rollback(bundle, config=cfg), execute=True, confirm=lambda c: True, config=cfg,
                   runner=lambda a: subprocess.CompletedProcess(a, 0, "ok", ""))
    return bundle


def test_postmortem_from_saved_bundle(tmp_path: Path, exec_config: Config, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)  # relative ADR folder, so no temp path (with a username) lands in the text
    bundle = _executed(tmp_path, exec_config)
    path = write_postmortem(bundle, tmp_path / "pm", adr_dir="docs/adr")
    assert path.name == "postmortem-inc-20261117-1405-checkout.md"
    md = path.read_text()
    for heading in ("## Timeline", "## Impact & Burn Rate", "## Contributing Factors",
                    "## What Worked / What Didn't", "## Action Items / ADR"):
        assert heading in md
    assert "likely contributing change `chg-checkout-payment-secret`" in md
    assert "argocd app rollback checkout-secrets 40" in md
    assert "docs/adr/0001-secret-rotation" in md
    assert "14.4x" in md
    assert "made after symptoms began" in md  # the 13:58 flag is not a cause
    assert bundle.mitigations[0].operator not in md.replace("_team_", "")  # blameless: no operator names


def test_postmortem_without_mitigation(tmp_path: Path) -> None:
    md = write_postmortem(_bundle(tmp_path), tmp_path, adr_dir=str(tmp_path / "adr")).read_text()
    assert "No executed mitigation is recorded" in md


def test_duration_ends_at_measured_recovery_not_rollback(tmp_path: Path, exec_config: Config) -> None:
    bundle = _executed(tmp_path, exec_config)
    md = render_postmortem(bundle, adr_dir=str(tmp_path)).markdown
    # the rollback ran, but recovery was never measured
    assert "**Recovered:** **Needs your input**" in md and "**Duration:** **Needs your input**" in md
    onset = bundle.measurements.onset_at
    assert onset is not None and f"{onset:%H:%M}" == "13:57"
    bundle.mitigations.append(MitigationAction(change_id=None, command=None, mode="recovery", recovery="Recovered",
                                               recovered_at=onset + timedelta(minutes=23)))
    md = render_postmortem(bundle, adr_dir=str(tmp_path)).markdown
    assert "**Duration:** 23 min (onset to measured recovery)" in md


def test_budget_comes_from_measured_errors(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    m = bundle.measurements
    assert m.failed_requests and m.failed_requests > 0 and m.total_requests
    md = render_postmortem(bundle, adr_dir=str(tmp_path)).markdown
    assert "measured failed requests" in md
    unmeasured = bundle.model_copy(update={"measurements": None})
    assert "**Error budget used:** **Needs your input**" in render_postmortem(unmeasured, adr_dir=str(tmp_path)).markdown


def test_regenerating_never_overwrites_edits(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    first = write_postmortem(bundle, tmp_path / "pm", adr_dir=str(tmp_path / "adr"))
    assert write_postmortem(bundle, tmp_path / "pm", adr_dir=str(tmp_path / "adr")) == first  # same content: same file
    first.write_text(first.read_text() + "\nHuman edit: the secret rotation lacked a dual-read window.\n")
    second = write_postmortem(bundle, tmp_path / "pm", adr_dir=str(tmp_path / "adr"))
    assert second != first and second.name.endswith("-v2.md")
    assert "Human edit" in first.read_text()


def test_two_incidents_same_service_and_day_get_different_files(tmp_path: Path) -> None:
    import copy

    a = _bundle(tmp_path)
    later = copy.deepcopy(demo_alert())
    for alert in later["alerts"]:
        alert["startsAt"] = "2026-11-17T18:30:00Z"
    b = a.model_copy(update={"incident": parse_webhook(later, config=demo_config())[0]})
    pa = write_postmortem(a, tmp_path / "pm", adr_dir=str(tmp_path))
    pb = write_postmortem(b, tmp_path / "pm", adr_dir=str(tmp_path))
    assert pa != pb and pa.exists() and pb.exists()


def test_adr_gets_next_free_number(tmp_path: Path) -> None:
    adr = tmp_path / "adr"
    assert next_adr_number(adr) == 1
    adr.mkdir()
    (adr / "0001-first.md").write_text("x")
    (adr / "0003-third.md").write_text("x")
    (adr / "README.md").write_text("x")
    assert next_adr_number(adr) == 4
    md = render_postmortem(_bundle(tmp_path), adr_dir=str(adr)).markdown
    assert "ADR-0004" in md
