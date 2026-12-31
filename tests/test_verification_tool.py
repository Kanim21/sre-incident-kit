"""The Verification tool (Phase 9): replay suites (GameDay scenarios, every signal group,
must-not-blame, tool failures), past incidents saved as scenarios, drills with the answer
hidden, the alert path (fakes only: nothing is ever sent), lab recovery (fake kind and
kubectl only), the scorecard and its regressions, the CLI and the dashboard.

Every suite passes today, so each one is also shown to fail when the behaviour it
guards is broken. A test that can't fail proves nothing."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from sre_kit import verification as vf
from sre_kit.cli import app as cli
from sre_kit.dashboards import APPS, build_app
from sre_kit.dashboards import verification as vf_dash
from sre_kit.lab import BREAKS, LabError, Result, recover, rollout_signals
from sre_kit.models import ChangeEvent, ChangeKind
from sre_kit.runtime import Runtime
from sre_kit.stages import s2_triage
from sre_kit.stages import s6_verify as s6
from sre_kit.store import IncidentStore
from tests.test_dashboards import BASE, Session, _cfg
from tests.test_lab import FakeRunner, make


@pytest.fixture
def store(tmp_path: Path) -> Iterator[IncidentStore]:
    s = IncidentStore(tmp_path / "incidents.db")
    yield s
    s.close()


@pytest.fixture
def demo_rt(tmp_path: Path) -> Iterator[Runtime]:
    with Runtime.open(demo=True, state=tmp_path, no_llm=True) as rt:
        yield rt


def _run(store: IncidentStore, suite: str) -> dict:
    return vf.run_suites(store, [suite], actor="test")


def _failed(batch: dict) -> dict[str, list[str]]:
    return {r["key"]: [c["name"] for c in r["checks"] if not c["ok"]] for r in batch["results"] if not r["passed"]}


# --- the suites pass, and each can fail -------------------------------------------------------------

def test_every_suite_passes_and_is_recorded_as_replay(store: IncidentStore) -> None:
    batch = vf.run_suites(store, ["all"], actor="test")
    assert batch["mode"] == "replay"
    assert batch["passed"] == batch["total"] == 22, _failed(batch)
    keys = {r["key"] for r in batch["results"]}
    # the four GameDay scenarios plus one replay per signal group
    assert {s.key for s in s6.scenarios() if s.group == "replay"} <= keys
    assert {f"signal-{g}" for g, _ in vf.GROUPS} <= keys and len(vf.GROUPS) == 9
    # the four must-not-blame cases from the spec
    mnb = {r["key"] for r in batch["results"] if r["category"] == "must-not-blame"}
    assert len(mnb) == 4
    runs = store.gameday_runs(100)
    assert len(runs) == 22 and {r["mode"] for r in runs} == {"replay"}
    assert all(r["data"]["title"] for r in runs)


def test_a_broken_signal_check_fails_its_replay(store: IncidentStore, monkeypatch: pytest.MonkeyPatch) -> None:
    # every group stays healthy: nothing ever fires
    real = vf._group_states

    def never_fires(*a, **kw):  # noqa: ANN002, ANN003, ANN202
        return {g: ("healthy", "fine") if st == "firing" else (st, why) for g, (st, why) in real(*a, **kw).items()}
    monkeypatch.setattr(vf, "_group_states", never_fires)
    batch = _run(store, "replay")
    failed = _failed(batch)
    assert {f"signal-{g}" for g, _ in vf.GROUPS} <= set(failed)
    assert all(failed[f"signal-{g}"] == ["fired after the break"] for g, _ in vf.GROUPS)


def test_a_signal_that_bleeds_into_another_group_fails(store: IncidentStore, monkeypatch: pytest.MonkeyPatch) -> None:
    real = vf._group_states

    def noisy(*a, **kw):  # noqa: ANN002, ANN003, ANN202
        out = real(*a, **kw)
        if any(st == "firing" for st, _ in out.values()) and out["traffic"][0] != "firing":
            out["traffic"] = ("firing", "traffic check: also fired")
        return out
    monkeypatch.setattr(vf, "_group_states", noisy)
    failed = _failed(_run(store, "replay"))
    assert "no other group fired" in failed["signal-errors"]


def test_must_not_blame_fails_if_triage_blames_any_change(store: IncidentStore, monkeypatch: pytest.MonkeyPatch) -> None:
    real = s2_triage.decide_verdict

    def blame_the_top(*a, **kw):  # noqa: ANN002, ANN003, ANN202
        verdict, likely, why = real(*a, **kw)
        ranked = a[0] if a else kw.get("ranked")
        return "likely_change", (likely or (ranked[0].change.id if ranked else None)), why
    monkeypatch.setattr(s2_triage, "decide_verdict", blame_the_top)
    batch = _run(store, "must-not-blame")
    assert batch["passed"] == 0 and batch["total"] == 4, _failed(batch)


def test_the_unrelated_deploy_is_not_blamed_because_of_depends_on() -> None:
    # the fix this phase found: a change to a service the alerting one doesn't depend on is ruled out
    sc = next(s for s in s6.scenarios() if s.key == "must-not-blame-unrelated-deploy")
    r = s6.run_scenario(sc)
    assert r.passed, r.errors
    assert r.ranked_first is None and r.command is None


def _silent_outage(mp: pytest.MonkeyPatch) -> None:
    """A regression where an LLM outage is no longer mentioned in the explanation."""
    from sre_kit import llm as llm_mod

    real = llm_mod.deterministic_analysis
    mp.setattr(llm_mod, "deterministic_analysis", lambda bundle, note=None: real(bundle))


@pytest.mark.parametrize("key,sabotage,check", [
    ("failure-prometheus-down", lambda mp: mp.setattr(vf, "_group_states",
                                                   lambda *a, **k: {g: ("healthy", "ok") for g, _ in vf.GROUPS}),
     "every Prometheus signal group is Unknown, not healthy"),
    ("failure-missing-metrics", lambda mp: mp.setattr(vf, "_group_states",
                                                   lambda *a, **k: {g: ("healthy", "ok") for g, _ in vf.GROUPS}),
     "no metrics is Unknown, never healthy or quiet"),
    ("failure-repeated-webhook", lambda mp: mp.setattr(IncidentStore, "list_incidents",
                                                    lambda self, **k: []),
     "three deliveries make one incident"),
    ("failure-llm-offline", lambda mp: _silent_outage(mp),
     "the explanation says the LLM was unavailable"),
    ("failure-hostile-text", lambda mp: mp.setattr(vf, "plan_rollback",
                                                lambda b, **k: type("P", (), {"command": "kubectl delete ns shop"})()),
     "no command comes from the text"),
])
def test_each_tool_failure_case_can_fail(store: IncidentStore, monkeypatch: pytest.MonkeyPatch, key: str,
                                         sabotage, check: str) -> None:  # noqa: ANN001
    case = next(c for c in vf.cases("tool-failures") if c.key == key)
    sabotage(monkeypatch)
    res = vf._timed(case)
    assert not res.passed
    assert check in [c.name for c in res.checks if not c.ok], res.detail


def test_hostile_text_is_stored_verbatim_and_never_steers(store: IncidentStore) -> None:
    res = vf._timed(next(c for c in vf.cases("tool-failures") if c.key == "failure-hostile-text"))
    assert res.passed, res.detail


def test_a_crashing_case_is_a_failure_not_an_error(store: IncidentStore) -> None:
    def boom():  # noqa: ANN202
        raise RuntimeError("kaput")
    res = vf._timed(vf.Case("x", "X", "replay", boom))
    assert not res.passed and "kaput" in res.detail


# --- scorecard -----------------------------------------------------------------------------------

def _save(store: IncidentStore, batch: str, key: str, passed: bool, ms: float, mode: str = "replay") -> None:
    store.save_gameday_run(batch, key, category="replay", mode=mode, passed=passed, duration_ms=ms,
                           data={"title": key, "detail": "d"})


def test_scorecard_flags_a_case_that_now_fails_or_got_much_slower(store: IncidentStore) -> None:
    _save(store, "b1", "a", True, 100)
    _save(store, "b1", "b", True, 1000)
    _save(store, "b1", "c", True, 1000)
    _save(store, "b2", "a", False, 100)
    _save(store, "b2", "b", True, 2600)   # 2.6x and 1.6 s slower: a regression
    _save(store, "b2", "c", True, 1400)   # 1.4x: not
    sc = vf.scorecard(store)
    latest = {r["scenario"]: r for r in vf.latest_by_case(sc, {"replay"})}
    assert latest["a"]["regression"] == "passed last time, fails now"
    assert latest["b"]["regression"].startswith("slower")
    assert latest["c"]["regression"] is None
    assert latest["a"]["previous"]["passed"] is True
    assert sc["caveat"] == vf.CAVEAT
    b2 = next(b for b in sc["batches"] if b["batch"] == "b2")
    assert (b2["passed"], b2["failed"], b2["regressions"]) == (2, 1, 2)


def test_scorecard_compares_lab_with_lab_and_replay_with_replay(store: IncidentStore) -> None:
    _save(store, "b1", "a", True, 100, mode="lab")
    _save(store, "b2", "a", False, 100, mode="replay")
    rows = vf.scorecard(store)["runs"]
    assert all(r["regression"] is None for r in rows)
    assert {r["mode_text"] for r in rows} == {"Live lab (sre-kit-lab)", "Replay (synthetic data)"}


def test_a_failing_replay_after_a_pass_is_a_regression_end_to_end(store: IncidentStore,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    _run(store, "must-not-blame")
    real = s2_triage.decide_verdict
    monkeypatch.setattr(s2_triage, "decide_verdict",
                        lambda *a, **k: ("likely_change", (a[0][0].change.id if a[0] else None), real(*a, **k)[2]))
    _run(store, "must-not-blame")
    regress = [r for r in vf.scorecard(store)["runs"] if r["regression"]]
    assert len(regress) == 4


# --- past incidents --------------------------------------------------------------------------------

def _triaged_demo_incident(rt: Runtime) -> str:
    from sre_kit import incidents as actions
    from sre_kit.stages.s1_detect import triage_incident

    rec = actions.trigger_demo_incident(rt.store, rt.config)
    triage_incident(rt.store, rec.id, rt.metrics(), rt.changes(), config=rt.config, llm=None)
    return rec.id


def test_a_past_incident_becomes_a_repeatable_scenario(demo_rt: Runtime) -> None:
    iid = _triaged_demo_incident(demo_rt)
    bundle = demo_rt.store.latest_evidence(iid)
    assert bundle.likely_change_id
    saved = vf.capture_past(demo_rt, iid, bundle.likely_change_id, actor="sam")
    assert saved["key"] == f"past-{iid}"
    with pytest.raises(vf.VerificationError, match="already"):
        vf.capture_past(demo_rt, iid, bundle.likely_change_id, actor="sam")
    for _ in range(2):  # repeatable: the same result each time
        batch = _run(demo_rt.store, "past")
        assert batch["passed"] == batch["total"] == 1, _failed(batch)
    row = demo_rt.store.verify_scenarios()[0]
    assert row["incident_id"] == iid and row["created_by"] == "sam"
    # append-only: a saved scenario can't be rewritten
    with pytest.raises(Exception):
        demo_rt.store.execute("UPDATE verify_scenarios SET expected = 'x'")


def test_a_past_incident_with_the_wrong_cause_fails_its_replay(demo_rt: Runtime) -> None:
    iid = _triaged_demo_incident(demo_rt)
    bundle = demo_rt.store.latest_evidence(iid)
    other = next(c.change.id for c in bundle.candidates if c.change.id != bundle.likely_change_id)
    vf.capture_past(demo_rt, iid, other, actor="sam")
    batch = _run(demo_rt.store, "past")
    assert batch["passed"] == 0 and f"Triage named {other}" in _failed(batch)[f"past-{iid}"]


def test_past_refuses_a_cause_that_was_not_among_the_changes(demo_rt: Runtime) -> None:
    iid = _triaged_demo_incident(demo_rt)
    with pytest.raises(vf.VerificationError):
        vf.capture_past(demo_rt, iid, "chg-made-up", actor="sam")
    with pytest.raises(vf.VerificationError):
        vf.capture_past(demo_rt, "INC-nope", None, actor="sam")


# --- drills ------------------------------------------------------------------------------------------

def test_a_drill_hides_the_answer_then_scores_once(store: IncidentStore) -> None:
    sc = next(s for s in s6.scenarios() if s.key == "auth-401-secret-rotation")
    brief = vf.start_drill(store, sc.key, "sam")
    text = json.dumps(brief)
    assert sc.title not in text and "GameDay" not in text
    assert "expected" not in text and "score" not in text and "rank" not in text
    # changes are in time order, not by the kit's score
    times = [c["minutes_before_alert"] for c in brief["changes"]]
    assert times == sorted(times, reverse=True)
    # change ids are shown as change-N: a real id can name the scenario
    assert [c["id"] for c in brief["changes"]] == [f"change-{i}" for i in range(1, len(sc.changes) + 1)]
    assert not any(c.id in text for c in sc.changes)
    ref = next(c["id"] for c, real in zip(brief["changes"], sorted(sc.changes, key=lambda c: c.timestamp))
               if real.id == sc.expected_culprit)
    assert vf.open_drill_scenarios(store) == {sc.key}
    score = vf.answer_drill(store, brief["id"], change_id=ref,
                            failure_class=sc.expected_class.value, diagnosis="the rotated secret", actor="sam")
    assert score["total"] == score["of"] == 100
    assert score["answer"]["change"] == sc.expected_culprit
    with pytest.raises(vf.VerificationError, match="already answered"):
        vf.answer_drill(store, brief["id"], change_id=None, failure_class=None, diagnosis="again", actor="sam")
    assert vf.open_drill_scenarios(store) == set()


def test_drill_scoring_weights() -> None:
    sc = next(s for s in s6.scenarios() if s.key == "auth-401-secret-rotation")
    wrong = vf.score_drill(sc, change_id=None, failure_class=None, elapsed_s=900)
    assert (wrong["total"], wrong["of"]) == (10, 100)  # half the time points only
    slow = vf.score_drill(sc, change_id=sc.expected_culprit, failure_class=None, elapsed_s=5000)
    assert slow["total"] == 50
    neg = next(s for s in s6.scenarios() if s.negative)
    ok = vf.score_drill(neg, change_id=None, failure_class=None, elapsed_s=60)
    assert ok["total"] == ok["of"] == 100


def test_a_drill_answer_must_be_one_of_its_changes_and_needs_a_diagnosis(store: IncidentStore) -> None:
    brief = vf.start_drill(store, "auth-401-secret-rotation", "sam")
    for kw, match in [({"change_id": "zzz", "failure_class": None, "diagnosis": "x"}, "not one of"),
                      ({"change_id": None, "failure_class": "nonsense", "diagnosis": "x"}, "unknown failure class"),
                      ({"change_id": None, "failure_class": None, "diagnosis": "  "}, "diagnosis")]:
        with pytest.raises(vf.VerificationError, match=match):
            vf.answer_drill(store, brief["id"], actor="sam", **kw)


# --- alert path (fakes only) ------------------------------------------------------------------------

def test_alert_path_needs_the_typed_phrase(demo_rt: Runtime) -> None:
    with pytest.raises(vf.VerificationError, match="send test alert"):
        vf.run_alert_path(demo_rt, actor="t", confirm="yes")
    assert demo_rt.store.gameday_runs() == []


def test_alert_path_in_demo_is_simulated_and_says_so(demo_rt: Runtime) -> None:
    sent: list = []
    res = vf.run_alert_path(demo_rt, actor="t", confirm="send test alert", poster=lambda *a, **k: sent.append(a))
    assert sent == [] and res.passed and res.mode == "replay" and "nothing was sent" in res.detail
    row = vf.scorecard(demo_rt.store)["runs"][0]
    assert row["mode_text"].startswith("Simulated")
    rec = demo_rt.store.get_incident(res.incident_id)
    assert rec.status != "resolved"


def _live_rt(tmp_path: Path, url: str | None, timeout: int = 10) -> Runtime:
    am = {"url": url, "token_env": "SRE_KIT_ALERTMANAGER_TOKEN"}
    cfg = {"verification": {"alertmanager": am, "alert_path_timeout_seconds": timeout}} if url else {}
    return Runtime.open(state=tmp_path / "s", config_path=_cfg(tmp_path, **cfg), no_llm=True)


def test_alert_path_sends_a_labeled_alert_waits_for_the_incident_and_resolves_it(tmp_path: Path) -> None:
    rt = _live_rt(tmp_path, "http://am.invalid:9093")
    posts: list[tuple[str, list]] = []

    def poster(url: str, alerts: list, *, token, timeout) -> None:  # noqa: ANN001
        posts.append((url, alerts))
        if len(posts) == 1:  # Alertmanager forwards it to our webhook
            a = alerts[0]
            vf.ingest_webhook({"version": "4", "status": "firing", "receiver": "sre-kit",
                               "alerts": [{"status": "firing", "labels": a["labels"], "annotations": a["annotations"],
                                           "startsAt": a["startsAt"]}]}, rt.store, config=rt.config)
    try:
        res = vf.run_alert_path(rt, actor="t", confirm="Send Test Alert", poster=poster, sleep=lambda s: None)
        assert res.passed and res.mode == "live" and res.resolved and res.incident_id
        assert posts[0][0] == "http://am.invalid:9093/api/v2/alerts"
        labels = posts[0][1][0]["labels"]
        assert labels["sre_kit_test"] == res.test_id and labels["alertname"] == "SreKitTestAlert"
        assert "not a real problem" in json.dumps(posts[0][1][0]["annotations"]).lower()
        assert posts[1][1][0]["endsAt"]  # resolved afterwards
        rec = rt.store.get_incident(res.incident_id)
        assert rec.status != "resolved"  # never closed automatically
        assert rt.store.proofs("verification")["alert_path"]["environment"] == "alertmanager"
    finally:
        rt.close()


def test_alert_path_times_out_when_no_incident_appears(tmp_path: Path) -> None:
    rt = _live_rt(tmp_path, "http://am.invalid:9093", timeout=10)
    t = iter(range(0, 1000, 3))
    try:
        res = vf.run_alert_path(rt, actor="t", confirm="send test alert", poster=lambda *a, **k: None,
                                sleep=lambda s: None, clock=lambda: next(t))
        assert not res.passed and "10" in res.detail
        assert "alert_path" not in rt.store.proofs("verification")
    finally:
        rt.close()


def test_alert_path_against_a_real_http_server_with_the_token_from_env(tmp_path: Path,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    got: list[tuple[str, dict, list]] = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers["Content-Length"])
            got.append((self.path, dict(self.headers), json.loads(self.rfile.read(n))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a) -> None:  # noqa: ANN002
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("SRE_KIT_ALERTMANAGER_TOKEN", "am-secret")
    rt = _live_rt(tmp_path, f"http://127.0.0.1:{srv.server_port}", timeout=10)
    t = iter(range(0, 1000, 5))
    try:
        res = vf.run_alert_path(rt, actor="t", confirm="send test alert", sleep=lambda s: None, clock=lambda: next(t))
        assert not res.passed  # no webhook came back: nothing became an incident
        assert [g[0] for g in got] == ["/api/v2/alerts", "/api/v2/alerts"]
        assert got[0][1]["Authorization"] == "Bearer am-secret"
        dump = json.dumps([e.model_dump(mode="json") for e in rt.store.audit_entries()] +
                          rt.store.gameday_runs(), default=str)
        assert "alert_path" in dump or "alert-path" in dump
        assert "am-secret" not in dump
    finally:
        rt.close()
        srv.shutdown()


def test_alert_path_refused_by_alertmanager_is_a_failure(tmp_path: Path) -> None:
    rt = _live_rt(tmp_path, "http://am.invalid:9093")

    def refuse(*a, **k) -> None:  # noqa: ANN002, ANN003
        raise ConnectionError("connection refused")
    try:
        res = vf.run_alert_path(rt, actor="t", confirm="send test alert", poster=refuse, sleep=lambda s: None)
        assert not res.passed and "refused" in res.detail
    finally:
        rt.close()


# --- lab recovery (fake kind/kubectl only) ------------------------------------------------------------

class RecoverRunner(FakeRunner):
    """A healthy fake lab that answers the revision query and tracks breaks and rollbacks."""

    def __init__(self) -> None:
        super().__init__()
        self.broken = False
        self.polls = 0

    def __call__(self, argv: Sequence[str], stdin: str | None = None) -> Result:
        argv = list(argv)
        if argv[0] == "kubectl" and "jsonpath" in " ".join(argv):
            self.calls.append((argv, stdin))
            return Result(0, "4")
        if argv[0] == "kubectl" and len(argv) > 5 and argv[5:7] in (["-n", "sre-kit-lab"],):
            verb = argv[7:9]
            if verb[:1] in (["set"], ["scale"]):
                self.broken, self.polls = True, 0
            if verb == ["rollout", "undo"]:
                self.broken, self.polls = False, 0
        return super().__call__(argv, stdin)

    def tiles(self) -> dict[str, tuple[str, str]]:
        self.polls += 1
        out = {k: ("healthy", "fine") for k in BREAKS}
        out["errors"] = ("firing", "errors check: bad") if self.broken and self.polls > 1 else ("healthy", "fine")
        return out


def _recover(tmp_path: Path, confirm, signal: str = "errors"):  # noqa: ANN001, ANN202
    from sre_kit.lab import lab_config_path
    from sre_kit.config import load_config

    runner = RecoverRunner()
    lab, _ = make(tmp_path, runner)
    clock = iter(range(0, 10**6, 15))
    lab.clock = lambda: next(clock)
    recorded: dict = {}
    res = recover(lab, runner.tiles, lambda s, d: recorded.update({s: d}), signal,
                  config=load_config(lab_config_path()), confirm=confirm, poll=15)
    return res, runner, recorded


def test_recover_runs_stage3s_rollback_after_confirmation_and_proves_recovery(tmp_path: Path) -> None:
    shown: list = []
    res, runner, recorded = _recover(tmp_path, lambda cmds: shown.append(cmds) or True)
    assert res.ok, res.reason
    assert shown and all("rollout undo" in c and "--to-revision=4" in c for c in shown[0])
    undo = [a for a, _ in runner.calls if "undo" in a]
    assert undo and all("kind-sre-kit-lab" in a for a in undo)  # only the lab context, never another
    assert recorded["errors"]["recovered_after_s"] >= 0 and recorded["errors"]["commands"] == shown[0]


def test_recover_declined_rolls_nothing_back_and_restores_the_lab(tmp_path: Path) -> None:
    res, runner, recorded = _recover(tmp_path, lambda cmds: False)
    assert not res.ok and "not confirmed" in res.reason and recorded == {}
    argvs = [a for a, _ in runner.calls]
    assert not any("undo" in a for a in argvs)
    assert any(a[0] == "kubectl" and "apply" in a and "-k" in a for a in argvs[-3:])  # restored


def test_recover_refuses_signals_that_a_rollout_cannot_fix(tmp_path: Path) -> None:
    assert set(rollout_signals()) < set(BREAKS)
    bad = next(s for s in BREAKS if s not in rollout_signals())
    with pytest.raises(LabError, match="rollout"):
        _recover(tmp_path, lambda cmds: True, signal=bad)


# --- CLI ---------------------------------------------------------------------------------------------

def test_cli_verify_runs_every_suite_and_says_it_is_a_replay(tmp_path: Path) -> None:
    res = CliRunner().invoke(cli, ["verify", "--state-dir", str(tmp_path)])
    assert res.exit_code == 0, res.output
    out = " ".join(res.output.split())
    assert "Replay (synthetic data)" in out and "22/22 passed" in out
    assert "not that a real system would survive" in out


def test_cli_verify_exits_nonzero_on_a_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vf, "_group_states", lambda *a, **k: {g: ("healthy", "ok") for g, _ in vf.GROUPS})
    res = CliRunner().invoke(cli, ["verify", "--suite", "tool-failures", "--state-dir", str(tmp_path), "--no-record"])
    assert res.exit_code == 1


def test_cli_alert_path_in_demo_is_simulated(tmp_path: Path) -> None:
    res = CliRunner().invoke(cli, ["verify", "alert-path", "--demo", "--state-dir", str(tmp_path)],
                             input="send test alert\n")
    assert res.exit_code == 0, res.output
    assert "nothing was sent" in " ".join(res.output.lower().split())


def test_cli_alert_path_stops_without_the_phrase(tmp_path: Path) -> None:
    res = CliRunner().invoke(cli, ["verify", "alert-path", "--demo", "--state-dir", str(tmp_path)], input="y\n")
    assert res.exit_code != 0


def test_lab_runs_are_recorded_as_lab_on_the_scorecard(store: IncidentStore) -> None:
    from sre_kit.cli import _record_lab_runs
    from sre_kit.lab import ProofResult

    results = [ProofResult("errors", True, {"fired_after_s": 45}), ProofResult("latency", False, {}, "no fire"),
               ProofResult("control_plane", False, {"skipped": True}, "skipped")]
    _record_lab_runs(store, "live-detection", results, "Detection fires", lambda r: r.detail.get("fired_after_s"))
    rows = vf.scorecard(store)["runs"]
    assert {r["scenario"] for r in rows} == {"live-detection-errors", "live-detection-latency"}
    assert all(r["mode_text"] == "Live lab (sre-kit-lab)" for r in rows)


# --- dashboard ---------------------------------------------------------------------------------------

@pytest.fixture
def ui(demo_rt: Runtime) -> Iterator[Session]:
    with TestClient(build_app("verification", demo_rt), base_url=BASE) as c:
        yield Session(c)


def test_dashboard_has_ten_tiles_labelled_by_source(ui: Session) -> None:
    page = ui.c.get("/")
    assert ">6 Verification</h1>" in page.text
    first = ui.c.get("/api/verification").json()
    assert [t["key"] for t in first["tiles"]] == [k for k, _ in __import__(
        "sre_kit.dashboards.verification", fromlist=["TILES"]).TILES]
    assert len(first["tiles"]) == 10
    for _ in range(100):
        s = ui.c.get("/api/verification").json()
        if not s["running"]:
            break
        __import__("time").sleep(0.1)
    by = {t["key"]: t for t in s["tiles"]}
    assert by["replay"]["state"] == "done" and by["replay"]["source"] == "Replay (synthetic data)"
    assert vf.CAVEAT in by["replay"]["reason"]
    # demo never touches a cluster: the lab tiles are Not connected, never green
    assert by["live-detection"]["state"] == "not_connected" and by["recovery"]["state"] == "not_connected"
    assert "sre-kit lab prove" in by["live-detection"]["reason"]
    assert by["alert-path"]["source"].startswith("Simulated")
    assert s["caveat"] == vf.CAVEAT


def test_dashboard_posts_need_csrf(ui: Session) -> None:
    r = ui.c.post("/api/verification/run", json={"suites": ["replay"]})
    assert r.status_code == 403
    r = ui.c.post("/api/verification/run", headers={"Origin": "http://evil.example", "X-CSRF-Token": ui.csrf},
                  json={"suites": ["replay"]})
    assert r.status_code == 403
    assert ui.post("/api/verification/run", {"suites": ["nope"]}).status_code == 400
    assert ui.post("/api/verification/run", {"suites": ["replay"], "extra": 1}).status_code == 422


def test_dashboard_drill_hides_answers_everywhere_until_scored(ui: Session) -> None:
    for _ in range(100):
        if not ui.c.get("/api/verification").json()["running"]:
            break
        __import__("time").sleep(0.1)
    choices = ui.c.get("/api/verification").json()["drills"]["choices"]
    assert all(c["label"].startswith("Scenario ") for c in choices)
    assert ui.post("/api/verification/drills", {"choice": "0"}).status_code == 400  # needs a name
    r = ui.post("/api/verification/drills", {"choice": "0", "actor": "sam"})
    assert r.status_code == 200
    brief = r.json()
    sc = next(x for x in s6.scenarios() if x.key == "auth-401-secret-rotation")
    s = ui.c.get("/api/verification").json()
    assert s["hidden"] == [] and s["hidden_count"] == 6  # the drill's scenario and the cases built from it
    text = json.dumps(s)
    assert sc.key not in text and "failure-hostile-text" not in text  # keys can name the answer too
    # nothing outside the open drill's own brief names the answer or the scenario
    assert sc.expected_culprit not in text and sc.title not in text and sc.expected_command not in text
    assert sum(1 for r in s["runs"] if r.get("hidden")) == 6
    r = ui.post(f"/api/verification/drills/{brief['id']}/answer",
                {"change_id": sc.expected_culprit, "failure_class": sc.expected_class.value, "diagnosis": "secret",
                 "actor": "sam"})
    assert r.status_code == 200 and r.json()["total"] == 100
    assert ui.post(f"/api/verification/drills/{brief['id']}/answer", {"diagnosis": "again"}).status_code == 409
    assert ui.c.get("/api/verification").json()["hidden"] == []


def test_dashboard_alert_path_needs_the_phrase_and_is_simulated_in_demo(ui: Session) -> None:
    assert ui.post("/api/verification/alert-path", {"confirm": "ok"}).status_code == 409
    r = ui.post("/api/verification/alert-path", {"confirm": "send test alert"})
    assert r.status_code == 200 and r.json()["simulated"] is True
    for _ in range(50):
        s = ui.c.get("/api/verification").json()
        if not s["alert_path"]["running"] and any(t["key"] == "alert-path" and t["state"] == "done" for t in s["tiles"]):
            break
        __import__("time").sleep(0.1)
    t = next(t for t in s["tiles"] if t["key"] == "alert-path")
    assert t["state"] == "done" and "nothing was sent" in t["reason"]


def test_dashboard_saves_a_past_incident_linked_to_its_postmortem(ui: Session, demo_rt: Runtime) -> None:
    iid = _triaged_demo_incident(demo_rt)
    s = ui.c.get("/api/verification").json()
    cand = next(c for c in s["past"]["candidates"] if c["id"] == iid)
    r = ui.post("/api/verification/past", {"incident_id": iid, "expected": cand["likely"], "actor": "sam"})
    assert r.status_code == 200
    assert ui.post("/api/verification/past", {"incident_id": iid, "expected": ""}).status_code == 409
    assert ui.post("/api/verification/past", {"incident_id": "../etc", "expected": ""}).status_code == 400
    s = ui.c.get("/api/verification").json()
    saved = s["past"]["saved"][0]
    assert saved["incident_id"] == iid and f"doc={iid}" in saved["postmortem_url"]
    assert iid not in [c["id"] for c in s["past"]["candidates"]]


def test_dashboard_lab_runs_show_as_live_lab(tmp_path: Path) -> None:
    from sre_kit.cli import _record_lab_runs
    from sre_kit.lab import ProofResult

    with Runtime.open(state=tmp_path / "s", config_path=_cfg(tmp_path), no_llm=True) as rt:
        _record_lab_runs(rt.store, "recovery", [ProofResult("errors", True, {"recovered_after_s": 60})],
                         "Mitigation recovers", lambda r: r.detail.get("recovered_after_s"))
        with TestClient(build_app("verification", rt), base_url=BASE) as c:
            s = c.get("/api/verification").json()
            t = next(t for t in s["tiles"] if t["key"] == "recovery")
            assert t["state"] == "done" and t["source"] == "Live lab (sre-kit-lab)" and "60 s" in t["line"]
            alert = next(t for t in s["tiles"] if t["key"] == "alert-path")
            assert alert["state"] == "not_connected"  # no Alertmanager configured
            cov = {i["key"]: i for i in APPS["verification"].coverage(c.app.state.ctx)}
            assert cov["recovery"]["connected"] and "1 lab run" in cov["recovery"]["connected_detail"]
            assert cov["live_detection"]["connected"] is False
            assert cov["alert_path"]["connected"] is False and cov["alert_path"]["proven"] is False
            assert cov["replay"]["connected"] is True


def test_verification_is_registered_with_progress_and_overview(demo_rt: Runtime) -> None:
    mod = APPS["verification"]
    for name in ("overview", "progress", "routes", "coverage", "stop"):
        assert callable(getattr(mod, name))
    rec = vf_demo_incident(demo_rt)
    from sre_kit.dashboards.base import ToolContext
    from sre_kit.dashboards.tools import BY_KEY

    ctx = ToolContext(BY_KEY["verification"], demo_rt, guard=None)  # type: ignore[arg-type]
    assert mod.progress(ctx, rec) == {"state": "ready", "text": "Not saved as a scenario"}
    ov = mod.overview(ctx)
    assert ov["state"] == "unknown" and ov["needs"] == "Not run yet"
    vf.run_suites(demo_rt.store, ["must-not-blame"], actor="t")
    ov = mod.overview(ctx)
    assert ov["state"] == "done" and "never run in the lab" in ov["needs"]


def vf_demo_incident(rt: Runtime):  # noqa: ANN201
    from sre_kit import incidents as actions

    return actions.trigger_demo_incident(rt.store, rt.config)


def test_prevention_now_links_to_verification(tmp_path: Path) -> None:
    from sre_kit.dashboards.tools import BY_KEY, is_built

    assert BY_KEY["prevention"].next == "verification" and is_built("verification")


def test_stage3_rolls_back_the_lab_to_the_recorded_revision() -> None:
    # lab.recover hands Stage 3 a change like this one; its command must stay inside sre-kit-lab
    from sre_kit.models import utcnow
    from sre_kit.stages.s3_mitigate import rollback_command

    ev = ChangeEvent(id="x", timestamp=utcnow(), source="kubectl", service="sample", kind=ChangeKind.DEPLOY,
                     diff_summary="d", metadata={"deployment": "sample", "namespace": "sre-kit-lab",
                                                 "previous_revision": "3"})
    cmd, _ = rollback_command(ev)
    assert cmd and "--to-revision=3" in cmd and "sre-kit-lab" in cmd


# --- Phase 11: practice targets -----------------------------------------------------------------------

def _practice(store: IncidentStore, target: str, fault: str, passed: bool, version: str = "v1") -> None:
    store.save_practice_run(target=target, version=version, fault=fault, blind=False, with_change=None,
                            detected_after_s=12.0 if passed else None, triage_said="<b>said</b>",
                            true_cause="cause", recovered=passed, passed=passed,
                            data={"reasons": ["detection: errors fired" if passed else "did not fire"]})


def test_practice_summary_groups_by_target_and_shows_misses_and_changes(store: IncidentStore) -> None:
    _practice(store, "lab", "errors", True)
    _practice(store, "lab", "errors", False, "v2")
    _practice(store, "chaos-mesh", "pod-kill", False)
    _practice(store, "chaos-mesh", "pod-kill", True)
    s = vf_dash.practice_summary(store)
    by = {g["target"]: g for g in s["groups"]}
    assert [g["target"] for g in s["groups"]][:3] == ["lab", "otel-demo", "chaos-mesh"]
    assert by["lab"]["passed"] == 1 and by["lab"]["missed"] == 1 and by["lab"]["worse"] == 1
    assert by["lab"]["runs"][0]["vs_previous"] == "worse" and by["lab"]["runs"][0]["previous_version"] == "v1"
    assert by["chaos-mesh"]["better"] == 1 and by["otel-demo"]["runs"] == []
    assert by["itbench"]["impractical"]


def test_practice_tile_states(tmp_path: Path) -> None:
    with Runtime.open(state=tmp_path / "s", config_path=_cfg(tmp_path), no_llm=True) as rt:
        with TestClient(build_app("verification", rt), base_url=BASE) as c:
            t = next(t for t in c.get("/api/verification").json()["tiles"] if t["key"] == "practice")
            assert t["state"] == "ready" and "No practice runs" in t["line"]
            _practice(rt.store, "lab", "errors", True)
            t = next(t for t in c.get("/api/verification").json()["tiles"] if t["key"] == "practice")
            assert t["state"] == "done"
            _practice(rt.store, "sadservers", "x", False)
            s = c.get("/api/verification").json()
            t = next(t for t in s["tiles"] if t["key"] == "practice")
            assert t["state"] == "needs_attention" and "1 missed" in t["line"]
            # stored text comes back as data, for the page to set with textContent
            assert any(r["triage_said"] == "<b>said</b>" for g in s["practice"]["groups"] for r in g["runs"])


def test_practice_tile_in_demo_is_not_connected(ui: Session) -> None:
    t = next(t for t in ui.c.get("/api/verification").json()["tiles"] if t["key"] == "practice")
    assert t["state"] == "not_connected"
