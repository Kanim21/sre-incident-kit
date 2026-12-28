"""Phase 4: ``sre-kit lab``. Everything here uses a fake runner and never starts kind, Docker or kubectl."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from sre_kit import lab as labmod
from sre_kit.cli import app
from sre_kit.lab import BREAKS, CONTEXT, Lab, LabError, LabRefused, Result, prove

MUTATING = {"apply", "set", "scale", "delete", "create", "build", "load", "patch", "edit", "replace", "rollout"}


def kubeconfig(server: str = "https://127.0.0.1:41234", contexts: Sequence[str] = (CONTEXT,)) -> str:
    return yaml.safe_dump({
        "apiVersion": "v1", "kind": "Config",
        "clusters": [{"name": c, "cluster": {"server": server}} for c in contexts],
        "contexts": [{"name": c, "context": {"cluster": c, "user": c}} for c in contexts],
        "users": [{"name": c, "user": {}} for c in contexts],
        "current-context": contexts[0] if contexts else ""})


class FakeRunner:
    """Answers kind/kubectl like a healthy sre-kit-lab, and records every call."""

    def __init__(self, *, clusters: str = "sre-kit-lab\n", config: str | None = None,
                 nodes: str = "node/sre-kit-lab-control-plane\n") -> None:
        self.clusters, self.config, self.nodes = clusters, config or kubeconfig(), nodes
        self.calls: list[tuple[list[str], str | None]] = []

    def __call__(self, argv: Sequence[str], stdin: str | None = None) -> Result:
        argv = list(argv)
        self.calls.append((argv, stdin))
        if argv[:3] == ["kind", "get", "clusters"]:
            return Result(0, self.clusters)
        if argv[:3] == ["kind", "export", "kubeconfig"] or argv[:3] == ["kind", "create", "cluster"]:
            Path(argv[argv.index("--kubeconfig") + 1]).write_text(self.config)
            if argv[1] == "create":
                self.clusters = "sre-kit-lab\n"
            return Result(0)
        if argv[0] == "kubectl" and "get" in argv and "nodes" in argv:
            return Result(0, self.nodes)
        return Result(0)

    def kubectl_verbs(self) -> list[list[str]]:
        out = []
        for argv, _ in self.calls:
            if argv[0] == "kubectl":
                rest = argv[5:]
                if rest[:2] == ["-n", "sre-kit-lab"]:
                    rest = rest[2:]
                out.append(rest)
        return out

    def mutations(self) -> list[list[str]]:
        return [a for a, _ in self.calls if a[0] in {"docker"} or (len(a) > 1 and a[1] in {"create", "delete", "load"})
                or (a[0] == "kubectl" and any(v in MUTATING for v in a[5:8]))]


def make(tmp_path: Path, runner: FakeRunner | None = None, **kw) -> tuple[Lab, FakeRunner]:
    r = runner or FakeRunner()
    return Lab(tmp_path, runner=r, sleep=lambda s: None, say=lambda m: None, **kw), r


# -- the guard ----------------------------------------------------------------------------------------

def test_guard_accepts_the_kits_own_kind_cluster(tmp_path: Path) -> None:
    lab, r = make(tmp_path)
    assert lab.guard() == "https://127.0.0.1:41234"
    for argv, _ in r.calls:
        if argv[0] == "kubectl":
            assert argv[1:5] == ["--kubeconfig", str(tmp_path / "lab" / "kubeconfig"), "--context", CONTEXT]
        if argv[:2] == ["kind", "export"]:
            assert argv[argv.index("--name") + 1] == "sre-kit-lab"


@pytest.mark.parametrize("context", ["kind-cluster-local", "kind-sre-kit-lab2", "prod", ""])
def test_any_other_context_is_refused_before_anything_runs(tmp_path: Path, context: str) -> None:
    lab, r = make(tmp_path, context=context)
    for call in (lab.guard, lab.up, lab.restore, lab.down, lambda: lab.break_("errors")):
        with pytest.raises(LabRefused, match="only on 'kind-sre-kit-lab'"):
            call()
    assert r.calls == []


def test_refused_without_the_kind_cluster(tmp_path: Path) -> None:
    lab, r = make(tmp_path, FakeRunner(clusters="cluster-local\nother\n"))
    with pytest.raises(LabRefused, match="no kind cluster named 'sre-kit-lab'"):
        lab.break_("errors")
    assert r.mutations() == []


@pytest.mark.parametrize("config,match", [
    (kubeconfig(server="https://10.0.0.5:6443"), "not on this machine"),
    (kubeconfig(server="https://example.com:443"), "not on this machine"),
    (kubeconfig(contexts=(CONTEXT, "kind-cluster-local")), "must hold only"),
    (kubeconfig(contexts=("kind-cluster-local",)), "must hold only"),
    ("{not yaml", "cannot read"),
])
def test_refused_when_the_kubeconfig_is_not_the_labs(tmp_path: Path, config: str, match: str) -> None:
    lab, r = make(tmp_path, FakeRunner(config=config))
    with pytest.raises(LabRefused, match=match):
        lab.break_("latency")
    assert r.mutations() == []


def test_refused_when_the_cluster_has_other_nodes(tmp_path: Path) -> None:
    lab, r = make(tmp_path, FakeRunner(nodes="node/sre-kit-lab-control-plane\nnode/worker\n"))
    with pytest.raises(LabRefused, match="expected only node/sre-kit-lab-control-plane"):
        lab.restore()
    assert r.mutations() == []


def test_the_users_kubeconfig_is_never_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KUBECONFIG", str(tmp_path / "users-own"))
    lab, r = make(tmp_path)
    lab.break_("errors")
    for argv, _ in r.calls:
        assert str(tmp_path / "users-own") not in argv
        if argv[0] == "kubectl":
            assert "--kubeconfig" in argv and "--context" in argv
        if argv[:2] in (["kind", "create"], ["kind", "export"], ["kind", "delete"]):
            assert argv[argv.index("--kubeconfig") + 1] == str(tmp_path / "lab" / "kubeconfig")


# -- up / break / restore / down ------------------------------------------------------------------------

def test_up_creates_the_cluster_and_passes_the_token_on_stdin_only(tmp_path: Path) -> None:
    lab, r = make(tmp_path, FakeRunner(clusters=""))
    lab.up(webhook_token="s3cret-token")
    argvs = [a for a, _ in r.calls]
    create = next(a for a in argvs if a[:3] == ["kind", "create", "cluster"])
    assert create[create.index("--name") + 1] == "sre-kit-lab"
    assert create[create.index("--config") + 1].endswith("kind/cluster.yaml")
    assert ["docker", "build", "-t", "sre-kit-sample:0.1.0"] == next(a for a in argvs if a[0] == "docker")[:4]
    assert any(a[:3] == ["kind", "load", "docker-image"] for a in argvs)
    assert any(a[-3:-1] == ["apply", "-k"] and a[-1].endswith("overlays/lab") for a in argvs)
    assert all("s3cret-token" not in " ".join(a) for a in argvs)
    stdins = [json.loads(s) for _, s in r.calls if s]
    assert stdins and stdins[0]["kind"] == "Secret" and stdins[0]["metadata"]["namespace"] == "sre-kit-lab"
    assert "s3cret-token" not in json.dumps(stdins)  # base64 in the manifest


def test_up_without_a_token_creates_no_secret(tmp_path: Path) -> None:
    lab, r = make(tmp_path)
    lab.up(webhook_token=None)
    assert not any(a[0] == "kind" and a[1] == "create" for a, _ in r.calls)  # it already existed
    assert all(s is None for _, s in r.calls)


@pytest.mark.parametrize("signal,expected", [
    ("errors", [["set", "env", "deployment/sample-stable", "SAMPLE_MODE=failing"],
                ["set", "env", "deployment/sample-canary", "SAMPLE_MODE=failing"]]),
    ("canary", [["set", "env", "deployment/sample-canary", "SAMPLE_MODE=failing"]]),
    ("latency", [["set", "env", "deployment/sample-stable", "SAMPLE_MODE=slow"],
                 ["set", "env", "deployment/sample-canary", "SAMPLE_MODE=slow"]]),
    ("traffic", [["scale", "deployment/sample-load", "--replicas=0"]]),
    ("saturation", [["set", "env", "deployment/sample-stable", "SAMPLE_MODE=oom"],
                    ["set", "env", "deployment/sample-canary", "SAMPLE_MODE=oom"]]),
    ("telemetry", [["set", "env", "deployment/sample-stable", "SAMPLE_MODE=silent"],
                   ["set", "env", "deployment/sample-canary", "SAMPLE_MODE=silent"]]),
    ("probes", [["scale", "deployment/sample-stable", "--replicas=0"],
                ["scale", "deployment/sample-canary", "--replicas=0"]]),
])
def test_break_changes_only_the_sample_service(tmp_path: Path, signal: str, expected: list[list[str]]) -> None:
    lab, r = make(tmp_path)
    lab.break_(signal)
    verbs = [v for v in r.kubectl_verbs() if v[:2] != ["get", "nodes"]]
    assert verbs[0][:2] == ["apply", "-k"]  # start from the overlay: one break at a time
    assert verbs[1:] == expected
    changes = [a for a, _ in r.calls if a[0] == "kubectl" and a[7:8] and a[7] in {"set", "scale"}]
    assert len(changes) == len(expected) and all(a[5:7] == ["-n", "sre-kit-lab"] for a in changes)


def test_control_plane_and_unknown_signals_are_refused_without_running(tmp_path: Path) -> None:
    lab, r = make(tmp_path)
    with pytest.raises(LabError, match="no Argo CD"):
        lab.break_("control_plane")
    with pytest.raises(LabError, match="unknown signal"):
        lab.break_("everything")
    assert r.calls == []


def test_down_deletes_only_sre_kit_lab(tmp_path: Path) -> None:
    lab, r = make(tmp_path)
    lab.down()
    deletes = [a for a, _ in r.calls if a[:2] == ["kind", "delete"]]
    assert len(deletes) == 1 and deletes[0][deletes[0].index("--name") + 1] == "sre-kit-lab"
    lab2, r2 = make(tmp_path, FakeRunner(clusters="cluster-local\n"))
    lab2.down()
    assert not any(a[:2] == ["kind", "delete"] for a, _ in r2.calls)


def test_a_failing_step_stops_with_its_error(tmp_path: Path) -> None:
    class Failing(FakeRunner):
        def __call__(self, argv, stdin=None):
            if argv[0] == "kubectl" and "set" in argv:
                self.calls.append((list(argv), stdin))
                return Result(1, "", "deployments.apps \"sample-stable\" not found")
            return super().__call__(argv, stdin)
    lab, _ = make(tmp_path, Failing())
    with pytest.raises(LabError, match="not found"):
        lab.break_("errors")


# -- prove -----------------------------------------------------------------------------------------------

class FakeCluster:
    """Tiles that fire while a signal is broken and recover after the restore."""

    def __init__(self, *, never_fire: set[str] = frozenset(), unknown: set[str] = frozenset(),
                 never_recover: set[str] = frozenset()) -> None:
        self.broken: str | None = None
        self.polls_since_change = 0
        self.never_fire, self.unknown, self.never_recover = never_fire, unknown, never_recover
        self.stuck: set[str] = set()

    def tiles(self) -> dict[str, tuple[str, str]]:
        self.polls_since_change += 1
        out = {}
        for key in BREAKS:
            if key in self.unknown:
                out[key] = ("unknown", "query failed: connection refused")
            elif key == "control_plane":
                out[key] = ("not_configured", "Argo CD not configured")
            elif (key == self.broken and key not in self.never_fire and self.polls_since_change > 2) or key in self.stuck:
                out[key] = ("firing", f"{key} check (sample): bad")
            else:
                out[key] = ("healthy", f"{key} check (sample): fine")
        return out


def wire(tmp_path: Path, cluster: FakeCluster) -> tuple[Lab, FakeRunner]:
    lab, r = make(tmp_path)
    orig_break, orig_restore = lab.break_, lab.restore

    def brk(signal: str):
        b = orig_break(signal)
        cluster.broken, cluster.polls_since_change = signal, 0
        return b

    def restore() -> None:
        orig_restore()
        if cluster.broken in cluster.never_recover:
            cluster.stuck.add(cluster.broken)
        cluster.broken, cluster.polls_since_change = None, 0
    lab.break_, lab.restore = brk, restore  # type: ignore[method-assign]
    clock = iter(range(0, 10**6, 15))
    lab.clock = lambda: next(clock)
    return lab, r


def test_prove_breaks_each_signal_checks_its_tile_restores_and_records(tmp_path: Path) -> None:
    cluster = FakeCluster()
    lab, r = wire(tmp_path, cluster)
    recorded: dict[str, dict] = {}
    results = prove(lab, cluster.tiles, lambda g, d: recorded.__setitem__(g, d), poll=15)
    by = {x.signal: x for x in results}
    assert set(recorded) == set(BREAKS) - {"control_plane"}
    assert all(by[s].ok for s in recorded)
    assert not by["control_plane"].ok and by["control_plane"].detail == {"skipped": True}
    d = recorded["errors"]
    assert d["fired_after_s"] > 0 and d["recovered_state"] == "healthy" and "errors check" in d["fired_with"]
    # every break was followed by an apply of the overlay (the restore)
    verbs = r.kubectl_verbs()
    last_break = max(i for i, v in enumerate(verbs) if v[0] in {"set", "scale"})
    assert any(v[:2] == ["apply", "-k"] for v in verbs[last_break:])


def test_prove_fails_a_signal_that_does_not_fire_and_still_restores(tmp_path: Path) -> None:
    cluster = FakeCluster(never_fire={"latency"})
    lab, r = wire(tmp_path, cluster)
    recorded: dict[str, dict] = {}
    results = prove(lab, cluster.tiles, lambda g, d: recorded.__setitem__(g, d), signals=["latency", "errors"],
                    fire_timeout=60)
    assert [x.ok for x in results] == [False, True]
    assert "did not fire within 60s" in results[0].reason
    assert set(recorded) == {"errors"}
    assert cluster.broken is None


def test_prove_never_records_unknown_as_proven(tmp_path: Path) -> None:
    cluster = FakeCluster(unknown={"errors"})
    lab, r = wire(tmp_path, cluster)
    recorded: dict[str, dict] = {}
    [res] = prove(lab, cluster.tiles, lambda g, d: recorded.__setitem__(g, d), signals=["errors"])
    assert not res.ok and res.reason.startswith("unknown before the break")
    assert recorded == {} and not any(v[0] in {"set", "scale"} for v in r.kubectl_verbs())


def test_prove_fails_when_the_tile_does_not_recover(tmp_path: Path) -> None:
    cluster = FakeCluster(never_recover={"traffic"})
    lab, _ = wire(tmp_path, cluster)
    recorded: dict[str, dict] = {}
    [res] = prove(lab, cluster.tiles, lambda g, d: recorded.__setitem__(g, d), signals=["traffic"],
                  recover_timeout=60)
    assert not res.ok and "did not recover" in res.reason and recorded == {}


def test_prove_refuses_another_cluster_before_any_break(tmp_path: Path) -> None:
    cluster = FakeCluster()
    lab, r = make(tmp_path, FakeRunner(config=kubeconfig(server="https://192.168.1.10:6443")))
    with pytest.raises(LabRefused):
        prove(lab, cluster.tiles, lambda g, d: None)
    assert r.mutations() == []


def test_proof_shows_on_the_detection_coverage(tmp_path: Path) -> None:
    from sre_kit.runtime import Runtime

    rt = Runtime.open(state=tmp_path, config_path=labmod.lab_config_path())
    try:
        rt.store.add_proof("detection", "errors", environment=labmod.ENVIRONMENT, detail={"fired_after_s": 90})
        assert rt.store.proofs("detection")["errors"]["environment"] == "kind-sre-kit-lab"
    finally:
        rt.close()


def test_lab_runtime_refuses_a_remote_prometheus(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = tmp_path / "remote.yaml"
    cfg.write_text("prometheus:\n  url: https://prometheus.example.com\n")
    monkeypatch.setattr(labmod, "lab_config_path", lambda: cfg)
    with pytest.raises(LabRefused, match="not on this machine"):
        labmod.lab_runtime(tmp_path)
    monkeypatch.setattr(labmod, "lab_config_path", lambda: Path(labmod.pack_dir() / "lab" / "sre-kit-lab.yaml"))
    rt = labmod.lab_runtime(tmp_path)
    rt.close()


# -- the CLI ---------------------------------------------------------------------------------------------

@pytest.fixture
def no_subprocess(monkeypatch: pytest.MonkeyPatch) -> list:
    calls: list = []

    def boom(*a, **k):
        calls.append(a)
        raise AssertionError(f"a lab test tried to run {a}")
    monkeypatch.setattr(subprocess, "run", boom)
    return calls


@pytest.mark.parametrize("args", [["up"], ["break", "errors"], ["restore"], ["down"], ["prove"]])
def test_cli_refuses_another_context(tmp_path: Path, args: list[str], no_subprocess: list) -> None:
    res = CliRunner().invoke(app, ["lab", *args, "--state-dir", str(tmp_path), "--context", "kind-cluster-local"])
    assert res.exit_code == 2, res.output
    assert "refused" in res.output and "kind-sre-kit-lab" in res.output
    assert no_subprocess == []


def test_cli_break_names_an_unbreakable_signal(tmp_path: Path, no_subprocess: list) -> None:
    res = CliRunner().invoke(app, ["lab", "break", "control_plane", "--state-dir", str(tmp_path)])
    assert res.exit_code == 1 and "no Argo CD" in res.output
    assert no_subprocess == []
