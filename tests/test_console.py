"""The Incident Console: one address, one menu, one sign-in, every built tool mounted inside."""

from __future__ import annotations

import re
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sre_kit.dashboards import APPS, TOOLS, build_console
from sre_kit.dashboards import detection as detection_mod
from sre_kit.dashboards.base import tool_url
from sre_kit.runtime import Runtime
from tests.test_dashboards import Session, _live

CONSOLE = "http://127.0.0.1:8000"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("SRE_KIT_DASHBOARD_TOKEN", "SRE_KIT_WEBHOOK_TOKEN", "SRE_KIT_PROMETHEUS_URL", "SRE_KIT_CONFIG"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def con(tmp_path: Path, env: None) -> Iterator[Session]:
    with Runtime.open(demo=True, state=tmp_path, no_llm=True) as rt:
        with TestClient(build_console(rt), base_url=CONSOLE) as client:
            yield Session(client, origin=CONSOLE)


def test_overview_page_is_the_console(con: Session) -> None:
    page = con.c.get("/")
    assert page.status_code == 200
    assert "<title>Incident Console</title>" in page.text and ">Incident Console</h1>" in page.text
    assert "DEMO" in page.text and "<script>" not in page.text
    assert "script-src 'self'" in page.headers["content-security-policy"]
    assert con.c.get("/static/console/console.js").status_code == 200


def test_menu_is_numbered_in_order_with_response_last(con: Session) -> None:
    menu = con.c.get("/api/menu").json()["menu"]
    assert [m["label"] for m in menu] == ["1 Detection", "2 Triage", "3 Mitigation", "4 Learning",
                                         "5 Prevention", "6 Verification", "Response"]
    assert [m["number"] for m in menu] == [1, 2, 3, 4, 5, 6, None]
    for m in menu:
        if m["key"] in APPS:
            assert m["built"] and m["url"] == f"/{m['key']}/"
        else:  # shown, but not a link
            assert not m["built"] and m["url"] is None


def test_tool_runs_inside_the_console_with_mount_aware_paths(con: Session) -> None:
    page = con.c.get("/detection/")
    assert page.status_code == 200
    assert ">1 Detection</h1>" in page.text and "<title>1 Detection · Incident Console</title>" in page.text
    assert 'content="/detection" name="sre-root"' in page.text or 'name="sre-root" content="/detection"' in page.text
    for asset in re.findall(r'(?:src|href)="(/[^"]+)"', page.text):
        assert con.c.get(asset).status_code == 200, asset
    assert "/static/detection/detection.js" in page.text and '"/static/detection' not in page.text
    board = con.c.get("/detection/api/board").json()
    assert len(board["groups"]) == 9


def test_one_session_and_csrf_for_every_tool(con: Session) -> None:
    # the token from the overview page works for a tool's state-changing call
    assert con.post("/detection/api/refresh").status_code == 200
    assert con.c.post("/detection/api/refresh", headers={"Origin": CONSOLE}).status_code == 403
    assert con.c.post("/detection/api/refresh", headers={"Origin": "http://evil.example",
                                                          "X-CSRF-Token": con.csrf}).status_code == 403
    cookies = [c for c in con.c.cookies.jar]
    assert [c.name for c in cookies] == ["srekit_console_sid"]


def test_login_at_the_console_protects_every_tool(tmp_path: Path, env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SRE_KIT_DASHBOARD_TOKEN", "console-secret-123")
    with _live(tmp_path) as rt, TestClient(build_console(rt), base_url=CONSOLE) as c:
        assert c.get("/detection/api/board").status_code == 401
        assert c.get("/api/overview").status_code == 401
        r = c.get("/detection/", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith("/login")
        assert c.get("/healthz").status_code == 200
        login = c.get("/login")
        csrf = re.search(r'name="csrf" value="([^"]+)"', login.text).group(1)
        r = c.post("/login", content=f"token=console-secret-123&csrf={csrf}&next=/detection/",
                   headers={"Origin": CONSOLE, "Content-Type": "application/x-www-form-urlencoded"},
                   follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/detection/"
        assert c.get("/detection/api/board").status_code == 200
        assert "console-secret-123" not in c.get("/detection/").text


def test_overview_cards_follow_the_six_steps(con: Session) -> None:
    data = con.c.get("/api/overview").json()
    assert [c["number"] for c in data["cards"]] == [1, 2, 3, 4, 5, 6]
    assert data["response"]["key"] == "response" and data["response"]["number"] is None
    det = data["cards"][0]
    assert det["built"] and det["state"] in {"healthy", "firing", "warning", "unknown", "not_configured"}
    assert det["needs"] and det["next_action"]["url"].startswith("/detection/")
    for c in data["cards"]:
        if not c["built"]:
            assert c["state"] == "not_built" and c["state_text"] == "Not built yet" and c["url"] is None


def test_selected_incident_progress_and_attention_count(con: Session) -> None:
    iid = con.post("/detection/api/demo/incident").json()["incident"]["id"]
    p = con.c.get(f"/api/progress/{iid}").json()
    assert [s["number"] for s in p["steps"]] == [1, 2, 3, 4, 5, 6]
    first = p["steps"][0]
    assert first["state"] == "needs_attention" and first["url"] == f"/detection/?incident={iid}"
    menu = {m["key"]: m for m in con.c.get("/api/menu").json()["menu"]}
    assert menu["detection"]["attention"] >= 1
    overview = con.c.get("/api/overview").json()
    assert [i["id"] for i in overview["incidents"]] == [iid]
    assert con.post(f"/detection/api/incidents/{iid}/ack", {"actor": "sam"}).status_code == 200
    first = con.c.get(f"/api/progress/{iid}").json()["steps"][0]
    assert first["state"] == "done" and "sam" in first["text"]
    assert con.c.get("/api/progress/INC-nope").status_code == 404
    assert con.c.get("/api/progress/..%2F..").status_code in (404, 422)


def test_a_broken_tool_does_not_break_the_console(con: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("deliberately broken")

    monkeypatch.setattr(detection_mod, "overview", boom)
    monkeypatch.setattr(detection_mod, "progress", boom)
    menu = con.c.get("/api/menu")
    assert menu.status_code == 200
    det = next(m for m in menu.json()["menu"] if m["key"] == "detection")
    assert det["error"] and det["built"]
    cards = con.c.get("/api/overview").json()["cards"]
    assert cards[0]["state_text"] == "Error" and "deliberately broken" not in cards[0]["needs"]
    assert con.c.get("/").status_code == 200
    # its own page keeps answering too: only the broken part fails
    assert con.c.get("/detection/api/board").status_code == 200


def test_a_tool_that_fails_to_start_shows_its_own_error(tmp_path: Path, env: None,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_ctx: object) -> None:
        raise RuntimeError("no start")

    monkeypatch.setattr(detection_mod, "start", boom)
    with Runtime.open(demo=True, state=tmp_path, no_llm=True) as rt, \
            TestClient(build_console(rt), base_url=CONSOLE) as c:
        assert c.get("/healthz").json()["tools"]["detection"] == "failed"
        page = c.get("/detection/")
        assert page.status_code == 503 and "1 Detection is not working" in page.text and "<script" not in page.text
        assert c.get("/detection/api/board").status_code == 503
        assert c.get("/").status_code == 200
        menu = c.get("/api/menu").json()["menu"]
        assert next(m for m in menu if m["key"] == "detection")["error"]
        assert c.get("/api/overview").status_code == 200


def test_background_polling_runs_once(con: Session) -> None:
    refreshers = [t for t in threading.enumerate() if isinstance(t, detection_mod.Refresher)]
    assert len(refreshers) == 1


def test_links_between_tools_stay_inside_the_console(con: Session) -> None:
    app = con.c.app
    sub = app.state.subs["detection"]
    url = tool_url(sub.state.ctx, None, "triage", incident="INC-1")  # type: ignore[arg-type]
    assert url == "/triage/?incident=INC-1"


def test_every_numbered_tool_is_in_the_menu() -> None:
    assert [t.number for t in TOOLS] == [1, 2, 3, 4, 5, 6, None]
    assert "detection" in APPS
