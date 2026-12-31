"""`sre-kit practice` and `sre-kit host-check` from the command line. No program is ever started."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sre_kit.cli import app
from sre_kit.lab import Result
from sre_kit.practice import check as checkmod
from sre_kit.practice import hostcheck as hc
from sre_kit.practice.targets import BUILD_ORDER
from sre_kit.store import IncidentStore

GIB = 1024**3


@pytest.fixture
def no_programs(monkeypatch: pytest.MonkeyPatch) -> list:
    """Every program goes through this fake: docker shows 2 GiB, nothing else is installed or running."""
    calls: list = []

    def runner(argv, stdin=None):
        calls.append(list(argv))
        if argv[:2] == ["docker", "info"]:
            return Result(0, str(2 * GIB))
        if argv[:2] == ["docker", "stats"]:
            return Result(0, "")
        return Result(1, "", "not here")

    real = checkmod.Probe

    def probe(state, **kw):
        return real(state, runner=runner, which=lambda n: None, disk_free=lambda p: 100 * GIB, exists=lambda p: False)

    def boom(*a, **k):
        raise AssertionError(f"tried to run {a}")

    monkeypatch.setattr(checkmod, "Probe", probe)
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    return calls


def run(*args: str):
    return CliRunner().invoke(app, list(args))


def test_list_names_every_target_in_build_order(no_programs):
    r = run("practice", "list")
    assert r.exit_code == 0, r.output
    pos = [r.output.index(n) for n in BUILD_ORDER]
    assert pos == sorted(pos) and "impractical" in r.output


def test_check_json_says_plainly_what_does_not_fit(tmp_path, no_programs):
    r = run("practice", "check", "otel-demo", "--state-dir", str(tmp_path), "--json")
    assert r.exit_code == 1
    doc = json.loads(r.output)
    assert doc["fits"] is False and doc["tools"] == [] and doc["blockers"]


def test_check_text_lists_tools_when_it_fits(tmp_path, no_programs):
    r = run("practice", "check", "sadservers", "--state-dir", str(tmp_path))
    assert r.exit_code == 0 and "2 Triage" in r.output


@pytest.mark.parametrize("target", ["lab", "otel-demo", "chaos-mesh", "killercoda", "aiopslab"])
def test_up_refuses_what_does_not_fit_and_starts_nothing(tmp_path, no_programs, target):
    r = run("practice", "up", target, "--state-dir", str(tmp_path))
    assert r.exit_code != 0 and "nothing" in r.output.replace("\n", " ")
    assert not any(c[0] in ("kind", "helm") and len(c) > 1 and c[1] in ("create", "install", "upgrade")
                   for c in no_programs)


def test_up_on_ssh_and_paste_targets_installs_nothing(tmp_path, no_programs):
    for t in ("linux-vm", "sadservers"):
        r = run("practice", "up", t, "--state-dir", str(tmp_path))
        assert r.exit_code == 2 and "never installed" in r.output.replace("\n", " ")


def test_run_refuses_impractical_and_blind_with_a_fault(tmp_path, no_programs):
    r = run("practice", "run", "itbench", "--state-dir", str(tmp_path))
    assert r.exit_code == 1 and "ITBench" in r.output or "itbench" in r.output
    r = run("practice", "run", "lab", "--blind", "--fault", "errors", "--state-dir", str(tmp_path))
    assert r.exit_code == 2 and "blind" in r.output


def _hc_file(tmp_path: Path) -> Path:
    p = tmp_path / "hc.json"
    p.write_text(json.dumps({"kind": hc.KIND, "host": ["box"], "disk": ["/dev/sda1 100 99 1 99% /"]}))
    return p


def test_sadservers_run_saves_a_miss_and_never_a_solution(tmp_path, no_programs):
    r = run("practice", "run", "sadservers", "--import", str(_hc_file(tmp_path)), "--scenario", "Saint John",
            "--missed", "--state-dir", str(tmp_path))
    assert r.exit_code == 0, r.output
    row = IncidentStore(tmp_path / "incidents.db").practice_runs(5)[0]
    assert row["target"] == "sadservers" and not row["passed"] and row["true_cause"].startswith("withheld")


def test_sadservers_scenario_names_are_checked(tmp_path, no_programs):
    r = run("practice", "run", "sadservers", "--import", str(_hc_file(tmp_path)), "--scenario", "$(x)",
            "--found", "--state-dir", str(tmp_path))
    assert r.exit_code == 2


def test_host_check_print_script_and_import(tmp_path, no_programs):
    r = run("host-check", "--print-script")
    assert r.exit_code == 0 and r.output.startswith("#!/bin/sh")
    r = run("host-check", "--import", str(_hc_file(tmp_path)), "--json")
    assert r.exit_code == 0
    doc = json.loads(r.output)
    assert doc["findings"][0]["what"] == "Disk space"
    r = run("host-check", "--print-script", "--ssh", "x")
    assert r.exit_code != 0


def test_practice_answer_prints_the_kit_answer(tmp_path, no_programs, monkeypatch):
    cfg = tmp_path / "c.yaml"
    cfg.write_text(json.dumps({"llm": {"enabled": False}, "services": {"cart": {"namespace": "x"}}}))
    r = run("practice", "answer", "--config", str(cfg), "--state-dir", str(tmp_path))
    # no Prometheus: every check is Unknown, so no "nothing fires" answer is given
    assert r.exit_code == 1 and "no answer" in r.output.replace("\n", " ")
