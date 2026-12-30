"""Phase 4: the detection pack in deploy/detection-pack.

These tests check the pack's files. They never contact a cluster. Tests that need
kustomize or promtool are skipped when the tool is missing (set $SRE_KIT_PROMTOOL to
point at promtool).
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from sre_kit import pack
from sre_kit.config import load_config
from sre_kit.paths import pack_dir
from sre_kit.signals import GROUPS
from sre_kit.stages.s5_prevent import exit_code, kustomize_patch_files, scan

PACK = Path(__file__).resolve().parents[1] / "deploy" / "detection-pack"
ALERTS = PACK / "components" / "alert-rules" / "sre-kit-alerts.yaml"
COMPONENTS = sorted(p.parent.name for p in (PACK / "components").glob("*/kustomization.yaml"))
GROUP_KEYS = [k for k, _ in GROUPS]
KUSTOMIZE = shutil.which("kustomize")
PROMTOOL = os.environ.get("SRE_KIT_PROMTOOL") or shutil.which("promtool")
needs_kustomize = pytest.mark.skipif(not KUSTOMIZE, reason="kustomize is not installed")
needs_promtool = pytest.mark.skipif(not PROMTOOL, reason="promtool not found (set $SRE_KIT_PROMTOOL)")


def _rules() -> list[dict]:
    """Every rule, with ``_group`` set from its rule group's name (``sre-kit.<group>``)."""
    doc = yaml.safe_load(ALERTS.read_text())
    return [{**r, "_group": g["name"].removeprefix("sre-kit.")} for g in doc["groups"] for r in g["rules"]]


def _kustomize(path: Path) -> str:
    return subprocess.run([KUSTOMIZE, "build", str(path)], capture_output=True, text=True, check=True).stdout


# -- the pack passes `sre-kit check` --------------------------------------------------------------

def test_pack_dir_points_at_the_pack() -> None:
    assert pack_dir().resolve() == PACK.resolve()


def test_sre_kit_check_passes_on_the_pack() -> None:
    findings = scan(PACK)
    assert exit_code(findings) == 0, [f"{f.file}:{f.line} {f.message}" for f in findings]
    # The pack's own files have no warnings either (deliberate lab exceptions carry an
    # ignore-check.sre-kit/<rule> annotation with the reason). The only warnings are in
    # omni-obs/proof/, verbatim copies of omni-obs's existing rules, which lack runbook_url
    # (see omni-obs/README.md).
    own = [f for f in findings if not f.file.startswith("omni-obs/proof/")]
    assert own == [], [f"{f.file}:{f.line} {f.message}" for f in own]
    # Phase 8 added missing-service-label: those copies have no service label either.
    assert {f.rule for f in findings} <= {"missing-runbook", "missing-service-label"}


def test_kustomize_patch_files_are_not_checked_as_workloads(tmp_path: Path) -> None:
    # A patch carries only the fields it changes; a full Deployment beside it is still checked.
    (tmp_path / "kustomization.yaml").write_text("resources: [app.yaml]\npatches:\n  - path: patch.yaml\n")
    (tmp_path / "patch.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: app}\nspec:\n  template:\n    spec:\n"
        "      containers:\n        - name: app\n          env: [{name: A, value: b}]\n")
    (tmp_path / "app.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: app}\nspec:\n  template:\n    spec:\n"
        "      containers:\n        - name: app\n          image: nginx:latest\n")
    assert kustomize_patch_files([tmp_path / "kustomization.yaml"]) == {(tmp_path / "patch.yaml").resolve()}
    files = {Path(f.file).name for f in scan(tmp_path)}
    assert "app.yaml" in files and "patch.yaml" not in files


# -- alert rules ------------------------------------------------------------------------------------

def test_every_alert_has_service_severity_and_a_runbook() -> None:
    alerts = [r for r in _rules() if "alert" in r]
    assert len(alerts) >= len(GROUP_KEYS)
    for r in alerts:
        labels, ann = r.get("labels", {}), r.get("annotations", {})
        assert labels.get("severity") in {"page", "ticket"}, r["alert"]
        assert labels.get("service") or "service" in r["expr"], r["alert"]
        assert ann.get("runbook_url", "").startswith("https://"), r["alert"]
        assert r["_group"] in GROUP_KEYS, r["alert"]


def test_every_phase_2_group_has_alerts_tests_and_a_runbook() -> None:
    groups = {r["_group"] for r in _rules() if "alert" in r}
    assert groups == set(GROUP_KEYS)
    for key in GROUP_KEYS:
        assert (PACK / "components" / "alert-rules" / "tests" / f"{key}.test.yaml").is_file(), key
        book = (PACK / "runbooks" / f"{key}.md").read_text()
        for section in ("## Confirm", "## Likely causes", "## Mitigate"):
            assert section in book, (key, section)
    for r in _rules():
        if "alert" in r:
            name = Path(r["annotations"]["runbook_url"]).name
            assert (PACK / "runbooks" / name).is_file(), r["annotations"]["runbook_url"]


def test_no_alert_reads_a_job_the_pack_never_scrapes() -> None:
    scrape = [p.read_text() for p in (PACK / "components").glob("*/scrape.yaml")]
    prom = next(d for d in yaml.safe_load_all((PACK / "base" / "prometheus.yaml").read_text())
                if d and d.get("kind") == "ConfigMap")["data"]["prometheus.yml"]
    assert pack.dead_job_selectors([ALERTS.read_text()], prom, scrape) == {}


@needs_promtool
def test_promtool_rule_unit_tests_pass() -> None:
    tests = sorted(str(p) for p in (PACK / "components" / "alert-rules" / "tests").glob("*.test.yaml"))
    assert len(tests) == len(GROUP_KEYS)
    r = subprocess.run([PROMTOOL, "test", "rules", *tests], capture_output=True, text=True,
                       cwd=PACK / "components" / "alert-rules")
    assert r.returncode == 0, r.stdout + r.stderr


# -- kustomize builds ---------------------------------------------------------------------------------

@needs_kustomize
def test_lab_overlay_builds_into_one_namespace() -> None:
    docs = [d for d in yaml.safe_load_all(_kustomize(PACK / "overlays" / "lab")) if d]
    for d in docs:
        if d["kind"] not in {"Namespace", "ClusterRole", "ClusterRoleBinding"}:
            assert d["metadata"].get("namespace") == "sre-kit-lab", (d["kind"], d["metadata"]["name"])
        for s in d.get("subjects") or []:
            assert s.get("namespace") == "sre-kit-lab", d["metadata"]["name"]
    names = {(d["kind"], d["metadata"]["name"]) for d in docs}
    for dep in ("prometheus", "sample-stable", "sample-canary", "sample-load", "kube-state-metrics",
                "blackbox-exporter", "alertmanager", "loki", "tempo"):
        assert ("Deployment", dep) in names or ("StatefulSet", dep) in names, dep
    # Every image is pinned.
    for d in docs:
        spec = (d.get("spec") or {}).get("template", {}).get("spec", {})
        for c in spec.get("containers", []) + spec.get("initContainers", []):
            assert ":" in c["image"] and not c["image"].endswith(":latest"), c["image"]
            assert c.get("resources", {}).get("limits", {}).get("memory"), c["name"]


@needs_kustomize
@pytest.mark.parametrize("component", COMPONENTS)
def test_each_component_turns_on_alone(component: str, tmp_path: Path) -> None:
    base = PACK / "base"
    (tmp_path / "kustomization.yaml").write_text(
        f"resources: [{os.path.relpath(base, tmp_path)}]\n"
        f"components: [{os.path.relpath(PACK / 'components' / component, tmp_path)}]\n")
    out = _kustomize(tmp_path)
    assert "kind: Deployment" in out


@needs_kustomize
@needs_promtool
def test_lab_prometheus_config_loads_in_promtool(tmp_path: Path) -> None:
    cfg = pack.layout_prometheus(_kustomize(PACK / "overlays" / "lab"), tmp_path)
    r = subprocess.run([PROMTOOL, "check", "config", str(cfg)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


# -- the omni-obs dead alert ---------------------------------------------------------------------------

PROOF = PACK / "omni-obs" / "proof"


def test_before_has_the_dead_thanos_query_selector_and_after_does_not() -> None:
    before = pack.dead_job_selectors([(PROOF / "before" / "slo-burn-rates.yaml").read_text()],
                                     (PROOF / "before" / "prometheus.yml").read_text(), [])
    assert "thanos-query" in before and "QueryLatencyP99High" in before["thanos-query"]
    after = pack.dead_job_selectors([(PROOF / "after" / "slo-burn-rates.yaml").read_text()],
                                    (PROOF / "after" / "prometheus.yml").read_text(), [])
    assert after == {}
    assert "thanos-query" in pack.scrape_job_names((PROOF / "after" / "prometheus.yml").read_text(), [])


def test_rule_job_selectors_ignore_negated_and_regex_matchers() -> None:
    text = ("groups:\n  - name: g\n    rules:\n      - alert: A\n"
            "        expr: 'up{job=\"a\"} + up{job!=\"b\"} + up{job=~\"c\"} + x{other_job=\"d\"}'\n")
    assert set(pack.rule_job_selectors(text)) == {"a"}


def test_glob_problems_find_a_wildcard_in_a_directory() -> None:
    bad = "rule_files: ['/etc/x/*/r.yaml']\nscrape_config_files: ['/etc/y/*.yaml']\n"
    assert len(pack.glob_problems(bad)) == 1
    assert pack.glob_problems((PROOF / "after" / "prometheus.yml").read_text()) == []


@needs_promtool
@pytest.mark.parametrize("name", ["before", "after"])
def test_omni_obs_proof_tests_pass(name: str) -> None:
    r = subprocess.run([PROMTOOL, "test", "rules", f"{name}.test.yaml"], capture_output=True, text=True,
                       cwd=PROOF)
    assert r.returncode == 0, r.stdout + r.stderr


def test_omni_obs_patches_carry_no_personal_details() -> None:
    patches = sorted((PACK / "omni-obs").glob("*.patch"))
    assert [p.name[:4] for p in patches] == ["0001", "0002", "0003"]
    for p in patches:
        text = p.read_text()
        assert text.startswith("From ") and "From: sre-incident-kit <noreply@localhost>" in text
        assert not re.search(r"[\w.+-]+@(?!localhost\b)[\w-]+\.[\w.]+", text.split("\n---\n", 1)[0]), p.name


# -- the lab config and the sample service --------------------------------------------------------------

def test_lab_config_loads_and_points_at_this_machine() -> None:
    cfg = load_config(PACK / "lab" / "sre-kit-lab.yaml")
    assert cfg.prometheus.url.startswith("http://127.0.0.1:")
    assert "sample" in cfg.services and cfg.services["sample"].canary


def _sample_app():
    spec = importlib.util.spec_from_file_location("sre_kit_sample_app", PACK / "sample-service" / "app.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    before, sys.dont_write_bytecode = sys.dont_write_bytecode, True  # no __pycache__ inside the pack
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


@pytest.fixture
def sample():
    mod = _sample_app()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    yield mod, base
    srv.shutdown()
    srv.server_close()


def _get(url: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_sample_service_exposes_request_error_latency_and_pool_metrics(sample, capsys) -> None:
    mod, base = sample
    assert _get(base + "/api/order")[0] == 200
    code, text = _get(base + "/metrics")
    assert code == 200
    for metric in ('http_requests_total{handler="/api/order",method="GET",code="200"} 1',
                   'http_request_duration_seconds_bucket{handler="/api/order",method="GET",le="+Inf"} 1',
                   "db_pool_in_use 0", "db_pool_max 10"):
        assert metric in text
    line = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert line["level"] == "info" and line["code"] == 200


def test_sample_failing_mode_returns_500_and_logs_errors(sample, capsys, monkeypatch) -> None:
    mod, base = sample
    mod.STATE["mode"] = "failing"
    monkeypatch.setattr(mod.random, "random", lambda: 0.0)
    assert _get(base + "/api/order")[0] == 500
    assert 'code="500"' in _get(base + "/metrics")[1]
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1])["level"] == "error"


def test_sample_silent_mode_stops_metrics_and_logs(sample, capsys) -> None:
    mod, base = sample
    mod.STATE["silent"] = True
    assert _get(base + "/api/order")[0] == 200
    assert _get(base + "/metrics")[0] == 503
    assert capsys.readouterr().out == ""


def test_sample_rejects_an_unknown_mode(monkeypatch) -> None:
    mod = _sample_app()
    monkeypatch.setenv("SAMPLE_MODE", "explode")
    with pytest.raises(SystemExit, match="SAMPLE_MODE must be one of"):
        mod.main()
    assert set(mod.MODES) == {"normal", "slow", "failing", "silent", "oom"}
