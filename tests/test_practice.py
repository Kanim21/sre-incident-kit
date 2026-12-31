"""Phase 11 practice: check, scoring, blind mode, guards and drivers. Fakes only; no cluster is contacted."""
from __future__ import annotations

import json
import subprocess
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace as NS

import pytest
import yaml

from sre_kit.lab import CONTEXT, DisposableLab, LabRefused, Result
from sre_kit.models import utcnow
from sre_kit.practice import aiopslab as al
from sre_kit.practice import drivers as dr
from sre_kit.practice import engine as en
from sre_kit.practice.check import Probe, check, parse_size
from sre_kit.practice.targets import BUILD_ORDER, GIB, TARGETS
from sre_kit.store import IncidentStore


# -- check --------------------------------------------------------------------------------------------

class FakeProbeRunner:
    def __init__(self, answers: dict[tuple[str, ...], Result]):
        self.answers, self.calls = answers, []

    def __call__(self, argv, stdin):
        self.calls.append(list(argv))
        for k, v in self.answers.items():
            if tuple(argv[:len(k)]) == k:
                return v
        return Result(1, "", "not faked")


def probe(tmp_path, answers, have=("kind", "kubectl", "helm", "docker", "kustomize", "ssh"), free=100 * GIB, files=()):
    return Probe(tmp_path, runner=FakeProbeRunner(answers), which=lambda n: f"/bin/{n}" if n in have else None,
                 disk_free=lambda p: free, exists=lambda p: p in files)


def docker(total_gib, used="0B / 0B"):
    return {("docker", "info"): Result(0, str(int(total_gib * GIB))), ("docker", "stats"): Result(0, used)}


def test_every_target_is_listed_in_build_order():
    assert set(BUILD_ORDER) == set(TARGETS)


def test_parse_size():
    assert parse_size("1.5GiB") == int(1.5 * GIB) and parse_size("10MB") == 10_000_000 and parse_size("x") is None


def test_otel_demo_fits_only_with_six_gib_free_and_offers_the_small_profile(tmp_path):
    base = {("kind", "get", "clusters"): Result(0, "sre-kit-lab\n"), ("helm", "version"): Result(0, "v3.15.0+g1")}
    rep = check("otel-demo", probe(tmp_path, {**base, **docker(5)}))
    assert not rep.fits and rep.tools == () and any("--profile small" in n for n in rep.notes)
    assert check("otel-demo", probe(tmp_path, {**base, **docker(5)}), profile="small").fits
    assert check("otel-demo", probe(tmp_path, {**base, **docker(8)})).tools == TARGETS["otel-demo"].tools


def test_docker_not_running_is_unknown_and_never_fits(tmp_path):
    rep = check("otel-demo", probe(tmp_path, {("kind", "get", "clusters"): Result(0, "sre-kit-lab"),
                                               ("helm", "version"): Result(0, "v3.15.0")}))
    row = next(r for r in rep.rows if r.what == "Docker memory free")
    assert row.ok is None and row.have == "unknown" and not rep.fits


def test_old_helm_is_a_blocker(tmp_path):
    rep = check("otel-demo", probe(tmp_path, {("kind", "get", "clusters"): Result(0, "sre-kit-lab"),
                                               ("helm", "version"): Result(0, "v3.10.0"), **docker(8)}))
    assert any("Helm" in b for b in rep.blockers)


def test_check_never_touches_a_cluster_or_the_current_context(tmp_path):
    for name in TARGETS:
        r = FakeProbeRunner({})
        check(name, Probe(tmp_path, runner=r, which=lambda n: None, disk_free=lambda p: 0, exists=lambda p: False))
        for argv in r.calls:
            assert argv[0] in ("docker", "kind", "helm", "git", "kustomize", "kubectl", "ssh")
            if argv[0] == "kubectl":
                assert argv[1] == "kustomize" or "--context" in argv
            assert not any(v in argv for v in ("apply", "delete", "create", "install", "patch"))


def test_disposable_target_without_context_checks_nothing(tmp_path):
    p = probe(tmp_path, {})
    rep = check("killercoda", p)
    assert not rep.fits and p.runner.calls == []


def test_disposable_cluster_rules(tmp_path):
    ok = {("kubectl", "--context", "kc", "get", "nodes", "-o", "name"): Result(0, "node/a\n"),
          ("kubectl", "--context", "kc", "get", "namespaces"): Result(0, "default kube-system kube-public kube-node-lease"),
          ("kubectl", "--context", "kc", "get", "nodes", "-o", "jsonpath={.items[*].status.allocatable.memory}"):
              Result(0, "3900Mi")}
    assert check("killercoda", probe(tmp_path, ok), context="kc").fits
    three = {**ok, ("kubectl", "--context", "kc", "get", "nodes", "-o", "name"): Result(0, "node/a node/b node/c")}
    assert not check("iximiuz", probe(tmp_path, three), context="kc").fits
    kc_ns = {**ok, ("kubectl", "--context", "kc", "get", "namespaces"):
             Result(0, "default kube-system kube-public kube-node-lease local-path-storage")}
    assert check("killercoda", probe(tmp_path, kc_ns), context="kc").fits  # a real Killercoda cluster
    other = {**ok, ("kubectl", "--context", "kc", "get", "namespaces"): Result(0, "default prod")}
    rep = check("kodekloud", probe(tmp_path, other), context="kc")
    assert not rep.fits and any("host check" in n for n in rep.notes)


def test_itbench_is_impractical_and_says_why(tmp_path):
    rep = check("itbench", probe(tmp_path, docker(32)))
    assert not rep.fits and rep.impractical and rep.blockers == [rep.impractical]


def test_sadservers_fits_for_triage_by_pasted_host_check(tmp_path):
    rep = check("sadservers", probe(tmp_path, {}))
    assert rep.fits and rep.tools == (2,)


# -- scoring and blind mode ----------------------------------------------------------------------------

F = en.Fault("errors-x", "errors on shop", "shop", "errors", "bad release")


def sc(**kw):
    args = dict(detected_group="errors", triage_service="shop", verdict="no_likely_change", groups={"errors"},
                named_change=None, recorded=None, injected_at=utcnow(), recovered=True)
    args.update(kw)
    return en.score(F, **args)


def test_no_change_found_with_right_symptom_and_service_is_a_pass():
    ok, passed, _ = sc()
    assert ok and passed


@pytest.mark.parametrize("kw", [dict(detected_group=None), dict(triage_service="other"), dict(groups={"latency"}),
                                dict(recovered=False), dict(verdict="not_enough_data")])
def test_each_failure_is_a_miss(kw):
    assert sc(**kw)[1] is False


def test_a_recorded_change_must_be_named():
    ev = en.change_event(NS(**{**F.__dict__, "change_kind": __import__("sre_kit.models", fromlist=["ChangeKind"]).ChangeKind.FEATURE_FLAG,
                               "change_source": "feature_flag", "change_diff": "flag x on"}), "lab", utcnow(), False)
    assert sc(recorded=ev, verdict="no_likely_change")[1] is False
    assert sc(recorded=ev, verdict="likely_change", named_change=ev)[1] is True


def test_blind_change_event_does_not_name_the_fault():
    from sre_kit.models import ChangeKind
    f = en.Fault("paymentFailure", "t", "payment", "errors", "c", change_kind=ChangeKind.FEATURE_FLAG,
                 change_diff="flagd: paymentFailure defaultVariant off -> on")
    ev = en.change_event(f, "otel-demo", utcnow(), blind=True)
    assert "paymentFailure" not in ev.diff_summary and "paymentFailure" not in ev.id


def test_choose():
    with pytest.raises(en.PracticeError):
        en.choose([F], "errors-x", blind=True)
    with pytest.raises(en.PracticeError):
        en.choose([], None, blind=True)
    assert en.choose([F], None, blind=True) is F
    with pytest.raises(en.PracticeError):
        en.choose([F], None, blind=False)


class FakeDriver:
    target = "fake"
    quiet = False

    def __init__(self, faults):
        self._faults, self.log = faults, []

    def version(self):
        return "fake 1"

    def faults(self):
        return list(self._faults)

    def guard(self):
        self.log.append("guard")

    def inject(self, f):
        self.log.append(("inject", f.key, self.quiet))

    def undo(self, f):
        self.log.append(("undo", f.key))


class FakeEngine:
    def __init__(self, seq):
        self.seq = list(seq)

    def evaluate(self, now):
        return self.seq.pop(0) if len(self.seq) > 1 else self.seq[0]


def res(group, service, state):
    return NS(group=group, service=service, state=state)


def fake_rt(tmp_path, seq):
    store = IncidentStore(tmp_path / "db")
    eng = FakeEngine(seq)
    rt = NS(store=store, config=None, signal_engine=lambda: eng, changes=lambda: NS(add=lambda evs: None))
    bundle = NS(verdict="no_likely_change", likely_change_id=None, candidates=[],
                symptom=NS(headline="errors on shop", groups=[NS(group="errors", state="fired")]))
    rt.triage = lambda iid, actor, llm: bundle
    return rt


@pytest.fixture
def fake_start(monkeypatch):
    seen = []

    def start(store, config, *, service, at, actor, title):
        seen.append(service)
        return NS(id="INC-1")

    import sre_kit.triage_actions as ta
    monkeypatch.setattr(ta, "start_from_service", start)
    return seen


def practice(drv, rt, out):
    t = {"now": 0.0}

    def clock():
        t["now"] += 1
        return t["now"]

    return en.Practice(drv, rt, clock=clock, sleep=lambda s: None, say=out.append, detect_timeout=5,
                       recover_timeout=5, poll=1)


HEALTHY = [res("errors", "shop", "healthy"), res("latency", "shop", "healthy")]
FIRING = [res("errors", "shop", "firing"), res("latency", "shop", "healthy")]


def test_full_run_passes_saves_and_starts_triage_from_what_fired(tmp_path, fake_start):
    drv, out = FakeDriver([F]), []
    rt = fake_rt(tmp_path, [HEALTHY, FIRING, HEALTHY])
    r = practice(drv, rt, out).run(fault="errors-x")
    assert r.passed and fake_start == ["shop"]
    assert drv.log[0] == "guard" and ("undo", "errors-x") in drv.log
    row = rt.store.practice_runs(5)[0]
    assert row["target"] == "fake" and row["passed"] and row["true_cause"] == "bad release"


def test_nothing_fires_is_a_saved_miss_and_the_fault_is_undone(tmp_path, fake_start):
    drv, out = FakeDriver([F]), []
    rt = fake_rt(tmp_path, [HEALTHY])
    r = practice(drv, rt, out).run(fault="errors-x")
    assert not r.passed and fake_start == [] and ("undo", "errors-x") in drv.log
    assert not rt.store.practice_runs(5)[0]["passed"]


def test_blind_hides_the_fault_until_triage_answers(tmp_path, fake_start):
    drv, out = FakeDriver([F]), []
    practice(drv, fake_rt(tmp_path, [HEALTHY, FIRING, HEALTHY]), out).run(blind=True)
    said = next(i for i, x in enumerate(out) if x.startswith("Triage said"))
    reveal = next(i for i, x in enumerate(out) if x.startswith("The fault was"))
    assert said < reveal and not any("errors on shop" in x and "Practice on" in x for x in out)
    assert ("inject", "errors-x", True) in drv.log  # the driver is quiet in blind mode


def test_refuses_when_something_already_fires(tmp_path, fake_start):
    drv = FakeDriver([F])
    with pytest.raises(en.PracticeError, match="already firing"):
        practice(drv, fake_rt(tmp_path, [FIRING]), []).run(fault="errors-x")
    assert not any(isinstance(x, tuple) and x[0] == "inject" for x in drv.log)


def test_refuses_a_fault_whose_signal_is_unknown(tmp_path, fake_start):
    drv = FakeDriver([F])
    with pytest.raises(en.PracticeError, match="can't be seen"):
        practice(drv, fake_rt(tmp_path, [[res("errors", "shop", "unknown")]]), []).run(fault="errors-x")


def test_detection_queries_never_name_the_fault_system():
    import re
    for p in Path("deploy/detection-pack").rglob("*.yaml"):
        if "chaos" in p.name or "values" in p.name:
            continue
        text = p.read_text()
        for expr in re.findall(r"(?:expr|query):\s*(.+)", text):
            assert not re.search(r"chaos|flagd|feature_flag", expr, re.I), (p, expr)


# -- the disposable-cluster guard -----------------------------------------------------------------------

class KcRunner:
    def __init__(self, nodes="node/a\n", namespaces="default kube-system kube-public kube-node-lease"):
        self.nodes, self.namespaces, self.calls = nodes, namespaces, []

    def __call__(self, argv, stdin=None):
        argv = list(argv)
        self.calls.append(argv)
        if argv[:2] == ["kubectl", "kustomize"]:
            return Result(0, subprocess.run(["kustomize", "build", argv[2]], capture_output=True, text=True,
                                            check=True).stdout)
        if "get" in argv and "nodes" in argv and "name" in argv:
            return Result(0, self.nodes)
        if "get" in argv and "namespaces" in argv:
            return Result(0, self.namespaces)
        if "get" in argv and "nodes" in argv:
            return Result(0, "10.0.0.5")
        if "--raw" in argv:
            pods = [{"podRef": {"namespace": "sre-kit-lab"}, "memory": {"workingSetBytes": 300 * 1024**2}}]
            return Result(0, json.dumps({"pods": pods}))
        return Result(0)


def dl(tmp_path, runner, **kw):
    return DisposableLab(tmp_path, runner=runner, say=lambda m: None, sleep=lambda s: None, **kw)


@pytest.mark.parametrize("kw, match", [
    (dict(context=None, phrase="disposable cluster"), "--context"),
    (dict(context=CONTEXT, phrase="disposable cluster"), "kind lab"),
    (dict(context="kc", phrase="yes"), "disposable cluster"),
    (dict(context="kc", phrase=None), "disposable cluster")])
def test_guard_refuses_before_running_anything(tmp_path, kw, match):
    r = KcRunner()
    with pytest.raises(LabRefused, match=match):
        dl(tmp_path, r, **kw).guard()
    assert r.calls == []


def test_guard_refuses_big_or_busy_clusters(tmp_path):
    with pytest.raises(LabRefused, match="3 nodes"):
        dl(tmp_path, KcRunner(nodes="node/a node/b node/c"), context="kc", phrase="disposable cluster").guard()
    with pytest.raises(LabRefused, match="prod"):
        dl(tmp_path, KcRunner(namespaces="default prod"), context="kc", phrase="disposable cluster").guard()


@pytest.mark.skipif(subprocess.run(["which", "kustomize"], capture_output=True).returncode != 0,
                    reason="kustomize not installed")
def test_up_stays_in_its_namespace_under_two_gib_and_always_names_the_context(tmp_path):
    r = KcRunner()
    rep = dl(tmp_path, r, context="kc", phrase="disposable cluster").up()
    assert rep.limits_bytes <= 2 * GIB and rep.used_bytes == 300 * 1024**2 and rep.within_memory
    for argv in r.calls:
        if argv[0] == "kubectl" and argv[1] != "kustomize":
            assert argv[1:3] == ["--context", "kc"]
    kinds = []
    for argv in r.calls:
        if "apply" in argv and "-k" in argv:
            docs = [d for d in yaml.safe_load_all(subprocess.run(["kustomize", "build", argv[-1]], capture_output=True,
                                                                text=True).stdout) if d]
            kinds = [(d["kind"], d["metadata"].get("namespace")) for d in docs]
    assert kinds and all(ns in (None, "sre-kit-lab") for _, ns in kinds)
    assert not any("loki" in str(a) or "tempo" in str(a) for a in r.calls)


# -- drivers (fake lab runner) ---------------------------------------------------------------------------

class LabRunner:
    def __init__(self, flags=None, helm_list=None):
        self.calls = []
        self.flags = flags if flags is not None else {"flags": {"paymentFailure": {
            "defaultVariant": "off", "variants": {"on": True, "off": False, "100%": 1}}}}
        self.helm_list = helm_list

    def __call__(self, argv, stdin=None):
        argv = list(argv)
        self.calls.append((argv, stdin))
        if argv[:3] == ["kind", "get", "clusters"]:
            return Result(0, "sre-kit-lab\n")
        if argv[:3] == ["kind", "export", "kubeconfig"]:
            Path(argv[argv.index("--kubeconfig") + 1]).write_text(yaml.safe_dump({
                "apiVersion": "v1", "kind": "Config", "clusters": [{"name": CONTEXT, "cluster": {"server": "https://127.0.0.1:1"}}],
                "contexts": [{"name": CONTEXT, "context": {"cluster": CONTEXT, "user": CONTEXT}}],
                "users": [{"name": CONTEXT, "user": {}}], "current-context": CONTEXT}))
            return Result(0)
        if argv[0] == "kubectl" and "nodes" in argv:
            return Result(0, "node/sre-kit-lab-control-plane\n")
        if argv[0] == "helm" and "list" in argv:
            return Result(0, json.dumps(self.helm_list or []))
        if argv[0] == "kubectl" and "configmap" in argv and "get" in argv:
            return Result(0, json.dumps({"data": {"demo.flagd.json": json.dumps(self.flags)}}))
        return Result(0)

    def argvs(self):
        return [a for a, _ in self.calls]


def lab(tmp_path, runner):
    from sre_kit.lab import Lab
    return Lab(tmp_path, runner=runner, say=lambda m: None, sleep=lambda s: None)


def test_otel_flag_flip_is_saved_restored_and_restarts_flagd(tmp_path):
    r = LabRunner(helm_list=[{"name": "otel-demo", "app_version": "3.2.0", "chart": "opentelemetry-demo-0.43.1"}])
    d = dr.OtelDemoDriver(lab(tmp_path, r), quiet=True)
    d.guard()
    f = next(x for x in d.faults() if x.key == "paymentFailure")
    d.inject(f)
    patch = next(a for a in r.argvs() if "patch" in a)
    body = json.loads(json.loads(patch[-1])["data"]["demo.flagd.json"])
    assert body["flags"]["paymentFailure"]["defaultVariant"] == "100%"
    assert any("restart" in a and "deployment/flagd" in a for a in r.argvs())
    assert d.saved.exists()
    d.undo(f)
    assert not d.saved.exists()
    last = [a for a in r.argvs() if "patch" in a][-1]
    assert json.loads(json.loads(last[-1])["data"]["demo.flagd.json"])["flags"]["paymentFailure"]["defaultVariant"] == "off"
    assert all("--context" in a and CONTEXT in a for a in r.argvs() if a[0] in ("kubectl",))
    assert all("--kube-context" in a for a in r.argvs() if a[0] == "helm")


def test_otel_refuses_when_not_installed(tmp_path):
    with pytest.raises(LabRefused, match="not installed"):
        dr.OtelDemoDriver(lab(tmp_path, LabRunner())).guard()


def test_otel_chart_is_pinned(tmp_path):
    r = LabRunner()
    dr.OtelDemoDriver(lab(tmp_path, r)).up(small=True)
    h = next(a for a in r.argvs() if a[0] == "helm")
    assert "--version" in h and h[h.index("--version") + 1] == "0.43.1" and any("values-small" in x for x in h)


def test_chaos_experiments_have_a_time_limit_random_name_and_cleanup(tmp_path):
    r = LabRunner(helm_list=[{"name": "chaos-mesh"}])
    d = dr.ChaosMeshDriver(lab(tmp_path, r), quiet=True)
    d.guard()
    assert any("delete" in a and "-l" in a for a in r.argvs())  # leftovers of an interrupted run
    for f in d.faults():
        d.inject(f)
        stdin = [s for a, s in r.calls if "apply" in a][-1]
        m = yaml.safe_load(stdin)
        assert m["spec"]["duration"] == "5m" and m["metadata"]["namespace"] == "sre-kit-lab"
        assert f.key not in m["metadata"]["name"] and m["metadata"]["labels"] == dr.MANAGED_BY
        d.undo(f)
    kinds = {e.kind for e in dr.CHAOS_EXPERIMENTS}
    assert {"PodChaos", "NetworkChaos", "StressChaos", "DNSChaos", "IOChaos"} <= kinds


def test_chaos_version_is_pinned(tmp_path):
    r = LabRunner()
    dr.ChaosMeshDriver(lab(tmp_path, r)).up()
    h = next(a for a in r.argvs() if a[0] == "helm")
    assert h[h.index("--version") + 1] == "2.8.10"


def test_port_forwards_bind_localhost_and_stop(tmp_path):
    procs = []

    class P:
        def __init__(self, argv):
            self.argv, self.stopped = argv, False

        def terminate(self):
            self.stopped = True

        def wait(self, timeout=None):
            return 0

    def spawn(argv):
        procs.append(P(argv))
        return procs[-1]

    d = dr.OtelDemoDriver(lab(tmp_path, LabRunner()))
    with d.forwarding(spawn=spawn):
        assert procs and all("127.0.0.1" in p.argv for p in procs)
    assert all(p.stopped for p in procs)


# -- AIOpsLab helpers ----------------------------------------------------------------------------------

def test_aiopslab_plan_skips_with_reasons():
    run, skipped = al.plan(["a-detection-1", "b-localization-1", "c-analysis-1", "d-mitigation-1", "BAD ID"])
    assert run == ["a-detection-1", "b-localization-1"]
    assert [p for p, _ in skipped] == ["c-analysis-1", "d-mitigation-1", "BAD ID"] and all(w for _, w in skipped)


def test_aiopslab_answer_format():
    results = [res("errors", "cart", "firing"), res("latency", "cart", "firing"), res("errors", "ad", "firing"),
               res("errors", "cluster", "firing"), res("x", "y", "unknown")]
    a = al.kit_answer(results)
    assert a == {"firing": True, "services": ["cart", "ad"], "unknown_checks": 1, "checks_with_data": 4}
    assert al.submit_text("detection", a) == '```\nsubmit("Yes")\n```'
    assert al.submit_text("localization", a) == '```\nsubmit(["cart", "ad"])\n```'
    assert al.submit_text("detection", al.kit_answer([])) == '```\nsubmit("No")\n```'
    with pytest.raises(ValueError):
        al.submit_text("mitigation", a)


def test_aiopslab_connector_output_parsing_ignores_noise():
    text = 'noise\n{"pid": "a-detection-1", "results": {"Detection Accuracy": "Correct"}}\n{bad\n{"x": 1}\n'
    assert al.parse_connector_output(text) == [{"pid": "a-detection-1", "results": {"Detection Accuracy": "Correct"}}]


def test_aiopslab_cluster_is_its_own_and_commit_pinned(tmp_path):
    (tmp_path / "co" / "kind").mkdir(parents=True)
    (tmp_path / "co" / "kind" / "kind-config-arm.yaml").write_text("kind: Cluster")
    r = FakeProbeRunner({("kind", "get", "clusters"): Result(0, ""), ("kind", "create"): Result(0), ("git",): Result(0, "abc123\n")})
    a = al.AiopsLab(tmp_path / "st", tmp_path / "co", runner=r)
    a.up()
    create = next(c for c in r.calls if c[:3] == ["kind", "create", "cluster"])
    assert create[create.index("--name") + 1] == "sre-kit-aiopslab" and str(a.kubeconfig) in create
    with pytest.raises(LabRefused, match="576c3f0"):
        a.check_commit()
    assert a.env("sre-kit", Path("c.yaml"))["KUBECONFIG"] == str(a.kubeconfig)


def test_connector_passes_no_secrets():
    text = al.connector_path().read_text()
    assert "API_KEY" not in text and "TOKEN" not in text


# -- store -------------------------------------------------------------------------------------------

def test_practice_runs_are_append_only_and_keep_misses(tmp_path):
    s = IncidentStore(tmp_path / "db")
    for passed in (True, False):
        s.save_practice_run(target="lab", version="v", fault="errors", blind=False, with_change=None,
                            detected_after_s=1.0 if passed else None, triage_said="x", true_cause="c",
                            recovered=True, passed=passed, data={"group": "errors"})
    rows = s.practice_runs(10)
    assert len(rows) == 2 and {bool(r["passed"]) for r in rows} == {True, False}
    assert all(isinstance(r["data"], dict) for r in rows)


_ = timedelta


KC_PLAYGROUND_NS = "default kube-system kube-public kube-node-lease local-path-storage cilium-secrets ckatbs"


def test_guard_allows_killercodas_own_namespaces_only_inside_killercoda(tmp_path):
    host = tmp_path / "killercoda-host"
    host.write_text("https://abc-PORT.spca.r.killercoda.com\n")
    inside = dict(context="kubernetes-admin@kubernetes", phrase="disposable cluster", killercoda_host_file=str(host))
    assert dl(tmp_path, KcRunner(namespaces=KC_PLAYGROUND_NS), **inside).guard() == "kubernetes-admin@kubernetes"
    # the same namespaces on a machine that isn't Killercoda: refused
    outside = {**inside, "killercoda_host_file": str(tmp_path / "missing")}
    with pytest.raises(LabRefused, match="cilium-secrets, ckatbs"):
        dl(tmp_path, KcRunner(namespaces=KC_PLAYGROUND_NS), **outside).guard()
    # any other namespace is still refused inside Killercoda, and named alone
    with pytest.raises(LabRefused, match=r"namespaces beyond the defaults and sre-kit-lab: prod$"):
        dl(tmp_path, KcRunner(namespaces=KC_PLAYGROUND_NS + " prod"), **inside).guard()


def test_check_allows_killercodas_own_namespaces_only_inside_killercoda(tmp_path):
    ok = {("kubectl", "--context", "kc", "get", "nodes", "-o", "name"): Result(0, "node/a"),
          ("kubectl", "--context", "kc", "get", "namespaces", "-o", "jsonpath={.items[*].metadata.name}"):
              Result(0, KC_PLAYGROUND_NS),
          ("kubectl", "--context", "kc", "get", "nodes", "-o", "jsonpath={.items[*].status.allocatable.memory}"):
              Result(0, "4Gi")}
    assert check("killercoda", probe(tmp_path, ok, files=("/etc/killercoda/host",)), context="kc").fits
    outside = check("killercoda", probe(tmp_path, ok), context="kc")
    ns_row = next(r for r in outside.rows if r.what == "Namespaces")
    assert not outside.fits and "cilium-secrets, ckatbs extra" in ns_row.have
    assert not check("kodekloud", probe(tmp_path, ok, files=("/etc/killercoda/host",)), context="kc").fits


@pytest.mark.parametrize("ns", ["cilium-secrets", "ckatbs"])
def test_each_killercoda_namespace_alone_is_refused_outside_killercoda(tmp_path, ns):
    names = f"default kube-system kube-public kube-node-lease local-path-storage {ns}"
    outside = dict(context="kc", phrase="disposable cluster", killercoda_host_file=str(tmp_path / "missing"))
    with pytest.raises(LabRefused, match=rf"namespaces beyond the defaults and sre-kit-lab: {ns}$"):
        dl(tmp_path, KcRunner(namespaces=names), **outside).guard()
    ok = {("kubectl", "--context", "kc", "get", "nodes", "-o", "name"): Result(0, "node/a"),
          ("kubectl", "--context", "kc", "get", "namespaces"): Result(0, names),
          ("kubectl", "--context", "kc", "get", "nodes", "-o", "jsonpath={.items[*].status.allocatable.memory}"):
              Result(0, "4Gi")}
    rep = check("killercoda", probe(tmp_path, ok), context="kc")
    assert not rep.fits and next(r for r in rep.rows if r.what == "Namespaces").have == f"{ns} extra"
