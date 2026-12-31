"""Final check: one demo incident through tools 1-6 inside the Incident Console, with Response updated."""
from __future__ import annotations

import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sre_kit.dashboards import build_console
from sre_kit.runtime import Runtime
from tests.test_console import CONSOLE, env  # noqa: F401  (fixture)
from tests.test_dashboards import Session


def _wait(pred, timeout: float = 15.0) -> None:  # noqa: ANN001
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return
        time.sleep(0.05)
    raise AssertionError("timed out")


def _ok(r) -> dict:  # noqa: ANN001
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture
def con(tmp_path: Path, env: None) -> Iterator[tuple[Session, Runtime]]:  # noqa: F811
    with Runtime.open(demo=True, state=tmp_path, no_llm=True) as rt:
        with TestClient(build_console(rt), base_url=CONSOLE) as client:
            yield Session(client, origin=CONSOLE), rt


def test_one_demo_incident_through_every_tool(con: tuple[Session, Runtime], monkeypatch: pytest.MonkeyPatch) -> None:
    s, rt = con
    ran: list = []

    def no_program(*a, **k):  # demo mode can never execute anything
        ran.append(a)
        raise AssertionError(f"demo tried to run {a}")
    monkeypatch.setattr(subprocess, "run", no_program)
    monkeypatch.setattr(subprocess, "Popen", no_program)
    # 1 Detection: the demo incident opens
    iid = _ok(s.post("/detection/api/demo/incident"))["incident"]["id"]
    assert any(i["id"] == iid for i in _ok(s.c.get("/detection/api/incidents"))["active"])

    # Response sees it at once: an escalation is running and nobody has acknowledged
    tiles = {t["key"]: t for t in _ok(s.c.get("/response/api/response"))["tiles"]}
    assert tiles["active"]["state"] == "needs_attention" and iid in tiles["active"]["reason"]

    # 2 Triage
    _wait(lambda: _ok(s.c.get(f"/triage/api/triage/{iid}"))["incident"]["triage_status"] == "complete")
    tri = _ok(s.c.get(f"/triage/api/triage/{iid}"))
    assert "checkout-secrets" in str(tri)  # the demo's real culprit, ranked from evidence

    # Response: acknowledge
    _ok(s.post("/response/api/response/ack", {"incident_id": iid, "actor": "Ana Test"}))
    assert rt.store.get_incident(iid).acknowledged_by == "Ana Test"

    # 3 Mitigation: approve the rollback; demo simulates and never runs anything
    m = f"/mitigation/api/mitigation/{iid}"
    mit_app = next(r.app for r in s.c.app.routes if getattr(r, "path", "") == "/mitigation")
    mit_app.sub.state.ctx.background[0].watch_seconds = 0.3  # the demo watch is 20 s
    rb = next(o for o in _ok(s.c.get(m))["options"] if o["key"] == "rollback")
    pv = _ok(s.post(f"{m}/preview", {"actor": "kim", "option_id": rb["id"]}))
    ap = _ok(s.post(f"{m}/approve", {"actor": "kim", "preview_id": pv["id"], "service": "checkout",
                                     "reason": "stop the 401s", "accept_risks": True}))
    assert _ok(s.post(f"{m}/execute", {"actor": "kim", "approval_id": ap["id"]}))["state"] == "simulated"
    _wait(lambda: _ok(s.c.get(m))["watches"] and _ok(s.c.get(m))["watches"][0]["state"] != "watching")
    assert _ok(s.c.get(m))["watches"][0]["state"] == "Recovered" and ran == []
    assert rt.store.get_incident(iid).status == "acknowledged"  # recovered, but never closed for you

    # a person resolves it in Detection
    _ok(s.post(f"/detection/api/incidents/{iid}/resolve", {"actor": "alice", "note": "rolled back the secret"}))

    # 4 Learning: draft the postmortem from the incident and save it
    lr = f"/learning/api/learning/{iid}"
    assert _ok(s.post(f"{lr}/generate", {"actor": "kim", "expect_version": 0}))["version"] == 1
    md = _ok(s.c.get(lr))["latest"]["markdown"]
    assert "checkout-secrets" in md and "## Impact" in md
    md += "\n\nReviewed by Kim."
    assert _ok(s.post(f"{lr}/save", {"actor": "kim", "markdown": md, "expect_version": 1}))["version"] == 2

    # 5 Prevention: scan the demo manifests
    sc = _ok(s.post("/prevention/api/prevention/scan", {"actor": "kim"}))
    assert sc

    # 6 Verification: replay through the kit's own code
    def replay_state() -> str:
        return {t["key"]: t for t in _ok(s.c.get("/verification/api/verification"))["tiles"]}["replay"]["state"]
    _wait(lambda: replay_state() != "unknown", 60)
    assert replay_state() == "done"

    # Response shows the acknowledgment and resolution; the console shows every step
    tiles = {t["key"]: t for t in _ok(s.c.get("/response/api/response"))["tiles"]}
    assert tiles["active"]["state"] != "needs_attention", tiles["active"]
    prog = _ok(s.c.get(f"/api/progress/{iid}"))
    steps = {st["key"]: st for st in prog["steps"]}
    assert [steps[k]["state"] for k in ("detection", "triage", "mitigation")] == ["done"] * 3
    assert steps["triage"]["text"] == "Likely chg-checkout-payment-secret"
    assert steps["learning"]["text"] == "Postmortem v2 draft"
    assert prog["response"]["state"] == "done" and prog["incident"]["resolved_by"] == "alice"
    assert ran == []
