"""CLI smoke tests: every stage runs in --demo mode."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from sre_kit.cli import app
from sre_kit.stages.s6_verify import scenarios

runner = CliRunner()


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path / ".sre-kit"


def test_demo_pipeline(state: Path, tmp_path: Path) -> None:
    for args in (["detect", "--demo", "--no-llm"], ["triage", "--demo", "--no-llm"], ["mitigate", "--demo"]):
        result = runner.invoke(app, args)
        assert result.exit_code == 0, result.output
    assert "argocd app rollback checkout-secrets 40" in result.output
    # demo mode can never execute, whatever is typed
    result = runner.invoke(app, ["mitigate", "--demo", "--execute"], input="y\n")
    assert result.exit_code == 0 and "refused" in result.output and "demo mode never executes" in result.output
    result = runner.invoke(app, ["postmortem", "--demo", "--out", str(tmp_path / "pm")])
    assert result.exit_code == 0, result.output
    assert (tmp_path / "pm" / "postmortem-inc-20261117-1405-checkout.md").is_file()


def test_check_and_gameday_exit_codes(state: Path) -> None:
    assert runner.invoke(app, ["check", "--demo"]).exit_code == 1
    good = Path(__file__).resolve().parents[1] / "fixtures" / "sample_manifests" / "good_deployment.yaml"
    assert runner.invoke(app, ["check", str(good)]).exit_code == 0
    result = runner.invoke(app, ["gameday"])
    n = len(scenarios())
    assert result.exit_code == 0 and f"{n}/{n} scenarios passed" in result.output


def test_live_mode_requires_prometheus(state: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SRE_KIT_PROMETHEUS_URL", raising=False)
    from sre_kit.paths import fixtures_dir

    result = runner.invoke(app, ["triage", "--alert", str(fixtures_dir() / "demo_alert.json"), "--no-llm"])
    assert result.exit_code == 2 and "prometheus-url" in result.output
