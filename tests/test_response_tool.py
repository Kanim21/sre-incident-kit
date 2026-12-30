"""The Response tool (Phase 10): on-call, paging, Slack and Teams, updates, the status page,
follow-ups and delivery health.

Fake providers only: nothing here can send a real page, message, heartbeat or public update
(conftest clears every Response secret and turns the background loop off). The cases the
spec names are each here: missed acknowledgments, provider failure, a restart in the middle
of an escalation, duplicate alerts, clock changes and an empty rotation."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from sre_kit import incidents as A
from sre_kit.cli import app as cli
from sre_kit.dashboards import APPS, build_app
from sre_kit.dashboards import response as dash
from sre_kit.response import oncall, statuspage
from sre_kit.response.engine import LEASE, LEASE_TTL, ResponseError, ResponseService, sha
from sre_kit.response.providers import FAILED, SENT, UNKNOWN, ChatError, Heartbeat, Page, Provider, Providers, Result
from sre_kit.response.slack import Commands, SocketMode
from sre_kit.runtime import Runtime
from tests.test_dashboards import Session

BASE = "http://127.0.0.1:8007"
T0 = datetime(2026, 6, 10, 12, 0, tzinfo=timezone.utc)   # a Wednesday, summer time in London and New York


# --- fakes ---------------------------------------------------------------------------------------

class FakePager(Provider):
    """Records every page. mode: ok | fail (provider said no) | raise (connection error) | timeout."""

    def __init__(self, name: str, channels: tuple[str, ...], mode: str = "ok") -> None:
        self.name, self.channels, self.mode = name, channels, mode
        self.sent: list[Page] = []

    def ready(self) -> tuple[bool, str]:
        return True, "fake"

    def send(self, page: Page) -> Result:
        self.sent.append(page)
        if self.mode == "fail":
            return Result(FAILED, "fake provider refused it")
        if self.mode == "raise":
            raise httpx.ConnectError("down")
        if self.mode == "timeout":
            raise httpx.ReadTimeout("slow")
        return Result(SENT, "fake accepted", ref=f"ref-{len(self.sent)}")

    def event(self, action: str, dedup_key: str, summary: str = "", **_: Any) -> Result:
        self.sent.append(Page("pagerduty", dedup_key, action, summary))
        return Result(SENT, f"fake PagerDuty {action}", dedup_key)


class FakeChat:
    simulated = False

    def __init__(self, name: str) -> None:
        self.name, self.down = name, False
        self.posted: list[tuple[str | None, str]] = []
        self.created: list[str] = []
        self.invited: list[tuple[str, list[str]]] = []

    def ready(self) -> tuple[bool, str]:
        return True, "fake"

    def post(self, channel: str | None, text: str) -> str:
        if self.down:
            raise ChatError(f"{self.name} is down")
        self.posted.append((channel, text))
        return "ts"

    def ephemeral(self, channel: str, user: str, text: str) -> None:
        self.posted.append((channel, text))

    def create_channel(self, name: str) -> tuple[str, str]:
        self.created.append(name)
        return f"CFAKE{len(self.created):04d}", name

    def channel_info(self, channel_id: str) -> str:
        return "linked-channel"

    def invite(self, channel_id: str, users: list[str]) -> None:
        self.invited.append((channel_id, users))


class FakeHeartbeat(Heartbeat):
    def __init__(self, rc: Any, configured: bool = True) -> None:
        super().__init__(rc)
        self.configured, self.pings = configured, 0

    def ready(self) -> tuple[bool, str]:
        return (True, "fake") if self.configured else (False, f"no heartbeat: set {self.cfg.url_env}")

    def ping(self) -> Result:
        self.pings += 1
        return Result(SENT, "fake monitor answered")


def fakes(rc: Any, **modes: str) -> Providers:
    p = {ch: FakePager(ch, (ch,), modes.get(ch, "ok")) for ch in ("ntfy", "email", "sms", "voice")}
    return Providers(p, FakePager("pagerduty", ("pagerduty",)), FakeChat("slack"), FakeChat("teams"),
                     FakeHeartbeat(rc, configured=modes.get("heartbeat", "on") == "on"))


# --- config --------------------------------------------------------------------------------------

PEOPLE = {
    "ana": {"name": "Ana Test", "timezone": "Europe/London", "ntfy_topic": "t-ana", "email": "ana@example.test",
            "slack_user": "U0ANA", "channels": ["ntfy", "email"]},
    "ben": {"name": "Ben Test", "timezone": "America/New_York", "phone": "+15550100001", "slack_user": "U0BEN",
            "channels": ["sms"]},
    "chi": {"name": "Chi Test", "timezone": "Asia/Singapore", "email": "chi@example.test", "channels": ["email"]},
}


def response_cfg(**over: Any) -> dict:
    rc = {
        "console_url": "http://console.test",
        "people": PEOPLE,
        "rotations": {
            "primary": {"timezone": "Europe/London", "start": "2026-01-05 09:00", "shift_hours": 168,
                        "members": ["ana", "ben", "chi"]},
            "secondary": {"timezone": "America/New_York", "start": "2026-01-05 09:00", "shift_hours": 168,
                          "members": ["ben", "chi", "ana"]},
        },
        "escalation": [{"targets": ["rotation:primary"], "wait_minutes": 5},
                       {"targets": ["rotation:secondary"], "wait_minutes": 10}],
        "slack": {"enabled": True, "allowed_users": ["U0ANA", "U0BEN"], "allowed_channels": ["C0OPS"],
                  "announce_channel": "C0OPS"},
        "teams": {"enabled": True},
        "status_page": {"title": "Shop status", "public_url": "https://status.example.test",
                        "components": {"checkout": {"name": "Checkout", "services": ["checkout"]},
                                       "search": {"name": "Search", "services": ["search"]}}},
    }
    rc.update(over)
    return rc


def write_cfg(tmp_path: Path, **over: Any) -> Path:
    body = {"llm": {"enabled": False},
            "services": {"checkout": {"namespace": "shop"}, "search": {"namespace": "shop"}},
            "response": response_cfg(**over)}
    path = tmp_path / "sre-kit.yaml"
    path.write_text(json.dumps(body))
    return path


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("SRE_KIT_DASHBOARD_TOKEN", "SRE_KIT_WEBHOOK_TOKEN", "SRE_KIT_PROMETHEUS_URL", "SRE_KIT_CONFIG"):
        monkeypatch.delenv(name, raising=False)


def open_rt(tmp_path: Path, **over: Any) -> Runtime:
    return Runtime.open(state=tmp_path, config_path=write_cfg(tmp_path, **over), no_llm=True)


@pytest.fixture
def rt(tmp_path: Path, env: None) -> Iterator[Runtime]:
    r = open_rt(tmp_path)
    yield r
    r.close()


def service(rt: Runtime, *, instance: str = "copy-a", **modes: str) -> ResponseService:
    return ResponseService(rt, fakes(rt.config.response, **modes), instance=instance)


def page_incident(rt: Runtime, *, severity: str = "page", service_: str = "checkout") -> Any:
    return A.create_manual(rt.store, rt.config, service=service_, severity=severity,
                           title="Checkout errors on db-1.prod.internal", actor="Ana Test", at=T0)


def sent(svc: ResponseService, ch: str) -> list[Page]:
    return svc.providers.paging[ch].sent


def tiles_now(rt: Runtime, svc: ResponseService, now: datetime) -> list[dict]:
    ctx = build_app("response", rt).state.ctx
    return dash.tiles(ctx, svc, dash.Worker(ctx, svc), now)


def attempts(svc: ResponseService, incident_id: str) -> list[dict]:
    return sorted(svc.rs.attempts(incident_id=incident_id, limit=500), key=lambda a: a["id"])


# --- paging ---------------------------------------------------------------------------------------

def test_page_severity_pages_the_primary_and_waits_for_an_ack(rt: Runtime) -> None:
    svc = service(rt)
    rec = page_incident(rt)
    r = svc.tick(T0)
    assert r["leader"] and r["started"] == [rec.id] and r["fired"] == [rec.id]
    # week of 2026-06-08 in a 3-person weekly rotation from 2026-01-05: (22 weeks) % 3 = 1 -> ben
    who, _ = oncall.person_at(rt.config.response, "primary", T0, [])
    first = rt.config.response.people[who]
    assert [a["status"] for a in attempts(svc, rec.id)] == [SENT] * len(first.channels)
    esc = svc.rs.escalation(rec.id)
    assert esc["state"] == "paging" and esc["step"] == 1
    assert svc.tick(T0 + timedelta(minutes=4))["fired"] == []      # still inside the 5 minute wait
    svc.acknowledge(rec.id, actor="Ana Test", now=T0 + timedelta(minutes=4))
    svc.tick(T0 + timedelta(minutes=30))
    assert svc.rs.escalation(rec.id)["state"] == "acknowledged"
    assert len(attempts(svc, rec.id)) == len(first.channels)        # no more pages after the ack


def test_ticket_and_info_do_not_page_by_default(rt: Runtime) -> None:
    svc = service(rt)
    rec = page_incident(rt, severity="ticket")
    assert svc.tick(T0)["started"] == []
    assert svc.rs.escalation(rec.id) is None and attempts(svc, rec.id) == []
    svc.page_anyway(rec.id, actor="Ana Test", now=T0)               # a person can choose to page
    svc.tick(T0)
    assert attempts(svc, rec.id)


def test_missed_acks_escalate_then_repage_from_the_top(rt: Runtime) -> None:
    svc = service(rt)
    rec = page_incident(rt)
    t = T0
    svc.tick(t)
    t += timedelta(minutes=5)
    svc.tick(t)                                   # step 2: secondary
    esc = svc.rs.escalation(rec.id)
    assert esc["step"] == 0 and esc["round"] == 2  # wrapped: the next fire is round 2, step 1
    t += timedelta(minutes=10)
    svc.tick(t)
    rows = attempts(svc, rec.id)
    assert {(a["round"], a["step"]) for a in rows} == {(1, 0), (1, 1), (2, 0)}
    assert svc.rs.escalation(rec.id)["state"] == "paging"
    timeline = [e.text for e in rt.store.timeline(rec.id) if e.kind == "page"]
    assert any("round 2" in x for x in timeline)


def test_provider_failure_moves_on_at_once_and_shows_failed(tmp_path: Path, env: None) -> None:
    rt = open_rt(tmp_path, escalation=[{"targets": ["person:ana"], "wait_minutes": 5},
                                        {"targets": ["person:ben"], "wait_minutes": 5}])
    try:
        svc = service(rt, ntfy="fail", email="raise")
        rec = page_incident(rt)
        svc.tick(T0)
        rows = attempts(svc, rec.id)
        assert {a["channel"]: a["status"] for a in rows} == {"ntfy": FAILED, "email": FAILED}
        esc = svc.rs.escalation(rec.id)
        assert esc["step"] == 1 and esc["note"].startswith("step 1: every page failed")
        svc.tick(T0 + timedelta(seconds=10))     # no 5-minute wait after a total failure
        assert any(a["person"] == "ben" and a["status"] == SENT for a in attempts(svc, rec.id))
        health = svc.rs.health()
        assert health["ntfy"]["last_fail_at"] and health["sms"]["last_ok_at"]
        # a provider error never leaks the request: only the error type
        assert all("down" not in a["detail"] for a in rows)
    finally:
        rt.close()


def test_a_read_timeout_is_unknown_not_failed(tmp_path: Path, env: None) -> None:
    rt = open_rt(tmp_path, escalation=[{"targets": ["person:ana"], "wait_minutes": 5}])
    try:
        svc = service(rt, ntfy="timeout", email="timeout")
        rec = page_incident(rt)
        svc.tick(T0)
        assert {a["status"] for a in attempts(svc, rec.id)} == {UNKNOWN}
        # Unknown is not a success, but it may have gone out: the step waits rather than racing on
        assert svc.rs.escalation(rec.id)["state"] == "paging"
    finally:
        rt.close()


def test_restart_mid_escalation_continues_and_never_resends(tmp_path: Path, env: None) -> None:
    rt = open_rt(tmp_path)
    svc = service(rt, instance="before")
    rec = page_incident(rt)
    svc.tick(T0)
    first = len(attempts(svc, rec.id))
    # a send that was in flight when the process died
    aid = svc.rs.claim(f"{rec.id}:9:9:ana:ntfy", incident_id=rec.id, round_=9, step=9, person="ana", channel="ntfy",
                       now=T0)
    rt.close()                                                   # "restart"
    rt2 = open_rt(tmp_path)
    try:
        svc2 = service(rt2, instance="after")
        # the old copy's lease runs out first; until then the new copy waits instead of paging twice
        assert svc2.tick(T0 + timedelta(seconds=30)) == {"leader": False, "holder": "before"}
        later = T0 + LEASE_TTL + timedelta(minutes=5)
        r = svc2.tick(later)
        assert r["leader"] and r["fired"] == [rec.id]           # the timer survived: step 2 fires
        rows = attempts(svc2, rec.id)
        stale = next(a for a in rows if a["id"] == aid)
        assert stale["status"] == UNKNOWN and "not sent again" in stale["detail"]
        assert len(rows) == first + 1 + len(rt2.config.response.people[
            oncall.person_at(rt2.config.response, "secondary", later, [])[0]].channels)
        assert all(a["round"] != 9 for a in rows if a["status"] != UNKNOWN)
    finally:
        rt2.close()


def test_two_running_copies_never_page_twice(rt: Runtime) -> None:
    a, b = service(rt, instance="a"), service(rt, instance="b")
    rec = page_incident(rt)
    assert a.tick(T0)["leader"] is True
    assert b.tick(T0)["leader"] is False
    total = len(sent(a, "ntfy")) + len(sent(a, "email")) + len(sent(a, "sms"))
    assert total == len(attempts(a, rec.id)) and len(sent(b, "ntfy")) + len(sent(b, "sms")) == 0
    # even if both believed they led (the lease expired mid-pass), the claim lets only one send
    a.rs.update_escalation(rec.id, step=0, round=1, next_at=T0)
    rt.store.query("DELETE FROM resp_lease")
    b.tick(T0 + timedelta(seconds=1))
    assert len(sent(b, "ntfy")) + len(sent(b, "email")) + len(sent(b, "sms")) == 0
    assert len(attempts(b, rec.id)) == total


def test_duplicate_alerts_make_one_escalation(rt: Runtime) -> None:
    from sre_kit.stages.s1_detect import ingest_webhook

    svc = service(rt)
    alert = {"status": "firing", "labels": {"alertname": "CheckoutErrors", "service": "checkout", "severity": "page",
                                            "namespace": "shop"},
             "annotations": {"summary": "errors"}, "startsAt": "2026-06-10T11:58:00Z", "fingerprint": "fp-1"}
    for i in range(5):
        a = dict(alert, fingerprint=f"fp-{i % 2}")
        ingest_webhook({"status": "firing", "alerts": [a]}, rt.store, config=rt.config)
        svc.tick(T0 + timedelta(seconds=i))
    open_ = [r for r in rt.store.list_incidents(limit=50) if r.status == "open"]
    assert len(open_) == 1
    assert len(svc.rs.escalations()) == 1
    who, _ = oncall.person_at(rt.config.response, "primary", T0, [])
    assert len(attempts(svc, open_[0].id)) == len(rt.config.response.people[who].channels)


def test_rate_limit_holds_pages(tmp_path: Path, env: None) -> None:
    rt = open_rt(tmp_path, max_pages_per_hour=2, escalation=[{"targets": ["person:ana"], "wait_minutes": 1}])
    try:
        svc = service(rt)
        one = page_incident(rt)
        svc.tick(T0)                                               # ana: ntfy + email = 2 pages
        two = page_incident(rt, service_="search")
        svc.tick(T0 + timedelta(seconds=5))
        assert attempts(svc, two.id) == []
        assert svc.rs.escalation(two.id)["note"].startswith("held: 2 pages in the last hour")
        assert any(r["action"] == "response.rate_limit" for r in rt.store.query("SELECT action FROM audit_log"))
        svc.tick(T0 + timedelta(hours=1, minutes=2))               # the hour rolls over: it pages
        assert attempts(svc, two.id)
        assert attempts(svc, one.id)
    finally:
        rt.close()


def test_clock_moving_back_restarts_the_wait_and_forward_fires_one_step(rt: Runtime) -> None:
    svc = service(rt)
    rec = page_incident(rt)
    svc.tick(T0)
    n = len(attempts(svc, rec.id))
    back = T0 - timedelta(hours=1)
    svc.tick(back)
    esc = svc.rs.escalation(rec.id)
    assert "clock moved back" in esc["note"] and len(attempts(svc, rec.id)) == n
    assert svc.tick(back + timedelta(minutes=4))["fired"] == []
    assert svc.tick(back + timedelta(minutes=5, seconds=1))["fired"] == [rec.id]
    # a big jump forward fires one step per pass, never a burst through the whole policy
    m = len(attempts(svc, rec.id))
    svc.tick(T0 + timedelta(days=1))
    rounds = {(a["round"], a["step"]) for a in attempts(svc, rec.id)}
    assert len(rounds) == 3 and len(attempts(svc, rec.id)) > m


def test_daylight_saving_hand_over_follows_local_time(tmp_path: Path, env: None) -> None:
    rt = open_rt(tmp_path, rotations={"primary": {"timezone": "Europe/London", "start": "2026-03-27 09:00",
                                                  "shift_hours": 24, "members": ["ana", "ben"]}},
                 escalation=[{"targets": ["rotation:primary"], "wait_minutes": 5}])
    try:
        rc = rt.config.response
        # UK clocks go forward on 2026-03-29. After it, 09:00 London is 08:00 UTC.
        before = oncall.person_at(rc, "primary", datetime(2026, 3, 30, 7, 59, tzinfo=timezone.utc), [])[0]
        after = oncall.person_at(rc, "primary", datetime(2026, 3, 30, 8, 1, tzinfo=timezone.utc), [])[0]
        assert before != after
        # and before the change 09:00 London was 09:00 UTC
        b2 = oncall.person_at(rc, "primary", datetime(2026, 3, 28, 8, 59, tzinfo=timezone.utc), [])[0]
        a2 = oncall.person_at(rc, "primary", datetime(2026, 3, 28, 9, 1, tzinfo=timezone.utc), [])[0]
        assert b2 != a2
        now, nxt = oncall.who(rc, "primary", datetime(2026, 3, 30, 7, 0, tzinfo=timezone.utc), [])
        assert nxt is not None and nxt.since == datetime(2026, 3, 30, 8, 0, tzinfo=timezone.utc)
        assert "BST" in oncall.local_text(nxt.since, "Europe/London")
    finally:
        rt.close()


def test_empty_rotation_is_a_gap_and_a_failed_attempt(tmp_path: Path, env: None) -> None:
    rt = open_rt(tmp_path, rotations={"primary": {"timezone": "UTC", "start": "2026-01-05 09:00", "members": []},
                                      "secondary": {"timezone": "UTC", "start": "2026-01-05 09:00",
                                                    "members": ["chi"]}})
    try:
        svc = service(rt)
        gaps = oncall.gaps(rt.config.response, T0, [], days=1)
        assert {g["kind"] for g in gaps} >= {"rotation", "policy"}
        rec = page_incident(rt)
        svc.tick(T0)
        [a] = attempts(svc, rec.id)
        assert a["status"] == FAILED and a["detail"].startswith("nobody to page")
        svc.tick(T0 + timedelta(seconds=10))                     # straight on to chi
        assert any(p.to == "chi@example.test" for p in sent(svc, "email"))
        tiles = {t["key"]: t for t in tiles_now(rt, svc, T0)}
        assert tiles["oncall"]["state"] == "needs_attention" and "gap" in tiles["oncall"]["reason"]
    finally:
        rt.close()


def test_overrides_and_swaps_change_who_is_on_call(rt: Runtime) -> None:
    svc = service(rt)
    rc = rt.config.response
    base = oncall.person_at(rc, "primary", T0, [])[0]
    other = next(p for p in rc.people if p != base)
    svc.add_override("primary", other, T0 - timedelta(hours=1), T0 + timedelta(hours=1), reason="dentist", actor="Ana")
    assert oncall.person_at(rc, "primary", T0, svc.rs.overrides(now=T0))[0] == other
    with pytest.raises(ResponseError):
        svc.add_override("primary", other, T0, T0 + timedelta(days=90), reason="", actor="Ana")
    with pytest.raises(ResponseError):
        svc.add_override("primary", "nobody", T0, T0 + timedelta(hours=1), reason="", actor="Ana")
    oid = svc.rs.overrides(now=T0)[0].id
    svc.cancel_override(oid, actor="Ana")
    assert oncall.person_at(rc, "primary", T0, svc.rs.overrides(now=T0))[0] == base


def test_pagerduty_hand_off_triggers_once_and_forwards_the_ack(tmp_path: Path, env: None) -> None:
    rt = open_rt(tmp_path, handoff="pagerduty")
    try:
        svc = service(rt)
        rec = page_incident(rt)
        svc.tick(T0)
        svc.tick(T0 + timedelta(minutes=20))
        pd = svc.providers.pagerduty.sent
        assert [p.title for p in pd] == ["trigger"]
        assert sent(svc, "ntfy") == [] and sent(svc, "email") == []
        A.acknowledge(rt.store, rec.id, actor="Ana Test")
        svc.tick(T0 + timedelta(minutes=21))
        svc.tick(T0 + timedelta(minutes=22))
        assert [p.title for p in pd] == ["trigger", "acknowledge"]
    finally:
        rt.close()


def test_test_page_is_labeled_and_audited(rt: Runtime) -> None:
    svc = service(rt)
    res = svc.test_page("email", person="ana", actor="cli")
    assert res.status == SENT
    [p] = sent(svc, "email")
    assert p.test and "[TEST]" in p.title and p.incident_id is None
    assert svc.rs.health()["email"]["last_test_at"]
    assert any(r["action"] == "response.test_page" for r in rt.store.query("SELECT action FROM audit_log"))
    with pytest.raises(ResponseError):
        svc.test_page("email", person=None, actor="cli")
    with pytest.raises(ResponseError):
        svc.test_page("carrier-pigeon", person="ana", actor="cli")


def test_heartbeat_only_from_the_leader_and_warns_when_missing(tmp_path: Path, env: None) -> None:
    rt = open_rt(tmp_path)
    try:
        a = service(rt, instance="a")
        b = service(rt, instance="b")
        a.tick(T0)
        b.tick(T0)
        assert a.providers.heartbeat.pings == 1 and b.providers.heartbeat.pings == 0
        off = service(rt, instance="a", heartbeat="off")
        tiles = {t["key"]: t for t in tiles_now(rt, off, T0)}
        assert tiles["delivery"]["state"] == "needs_attention"
        assert "No heartbeat" in tiles["delivery"]["line"]
    finally:
        rt.close()


# --- chat ----------------------------------------------------------------------------------------

def test_chat_down_queues_messages_and_the_incident_continues(rt: Runtime) -> None:
    svc = service(rt)
    rec = page_incident(rt)
    slack = svc.providers.slack
    slack.down = True
    svc.link_channel(rec.id, "C0INC1", actor="Ana Test")
    svc.post_update(rec.id, "responders", "Rolled back; watching errors", actor="Ana Test", now=T0)
    queued = svc.rs.outbox(status="queued")
    assert queued and all(q["platform"] == "slack" for q in queued)
    svc.tick(T0)                                     # paging is not held up by chat
    assert attempts(svc, rec.id)
    assert svc.rs.health()["slack"]["last_fail_at"]
    slack.down = False
    svc.tick(T0 + timedelta(minutes=10))             # backoff passed
    assert svc.rs.outbox(status="queued") == []
    assert any(c == "C0INC1" and "Rolled back; watching errors" in t for c, t in slack.posted)


def test_outbox_gives_up_after_repeated_failures_and_can_be_retried(rt: Runtime) -> None:
    svc = service(rt)
    svc.providers.teams.down = True
    item = svc.queue_chat("teams", "update", "hello", target=None, incident_id=None, now=T0)
    t = T0
    for _ in range(12):
        t += timedelta(hours=1)
        svc.flush(t)
    [failed] = svc.rs.outbox(status="failed")
    assert failed["id"] == item["id"]
    svc.providers.teams.down = False
    assert svc.retry_message(failed["id"], actor="Ana Test")["status"] == "sent"


def test_slack_commands_check_user_and_channel(rt: Runtime) -> None:
    svc = service(rt)
    cmd = Commands(svc)
    r = cmd.handle(user_id="U0EVIL", user_name="mallory", channel_id="C0OPS", text="declare checkout page boom")
    assert r.text.startswith("Not allowed") and not rt.store.list_incidents(limit=5)
    r = cmd.handle(user_id="U0ANA", user_name="ana", channel_id="C0RANDOM", text="declare checkout page boom")
    assert r.text.startswith("Not allowed")
    assert sum(1 for x in rt.store.query("SELECT outcome FROM audit_log WHERE action = 'response.slack'")
               if x["outcome"] == "refused") == 2
    r = cmd.handle(user_id="U0ANA", user_name="ana", channel_id="C0OPS", text="declare checkout page Errors <!channel>")
    [rec] = rt.store.list_incidents(limit=5)
    assert rec.incident.severity.value == "page" and r.public
    assert "<!channel>" not in SocketMode(svc).envelope(json.dumps({
        "type": "slash_commands", "envelope_id": "e1",
        "payload": {"command": "/incident", "user_id": "U0ANA", "channel_id": "C0OPS",
                    "text": f"status {rec.id}"}}))["payload"]["text"]
    cmd.handle(user_id="U0BEN", user_name="ben", channel_id="C0OPS", text=f"ack {rec.id}")
    assert rt.store.get_incident(rec.id).status == "acknowledged"
    assert rt.store.get_incident(rec.id).acknowledged_by == "Ben Test"
    cmd.handle(user_id="U0ANA", user_name="ana", channel_id="C0OPS", text=f"lead {rec.id} <@U0BEN>")
    assert rt.store.get_incident(rec.id).lead == "Ben Test"
    cmd.handle(user_id="U0ANA", user_name="ana", channel_id="C0OPS", text=f"severity {rec.id} ticket")
    assert rt.store.get_incident(rec.id).incident.severity.value == "ticket"
    cmd.handle(user_id="U0ANA", user_name="ana", channel_id="C0OPS", text=f"update {rec.id} Errors falling")
    assert any(u["audience"] == "responders" for u in svc.rs.updates(rec.id))
    cmd.handle(user_id="U0ANA", user_name="ana", channel_id="C0OPS", text=f"resolve {rec.id}")
    assert rt.store.get_incident(rec.id).status == "resolved"


@pytest.mark.parametrize("text", ["rollback checkout", "INC-1 approve rollback", "restart the pods",
                                  "scale checkout to 0", "run kubectl delete pod x", "status; kubectl apply -f x"])
def test_live_system_changes_are_never_approved_from_chat(rt: Runtime, text: str) -> None:
    svc = service(rt)
    rec = page_incident(rt)
    r = Commands(svc).handle(user_id="U0ANA", user_name="ana", channel_id="C0OPS", text=text)
    assert "http://console.test/mitigation/" in r.text
    assert not r.public
    assert rt.store.get_incident(rec.id).status == "open"
    assert not rt.store.query("SELECT id FROM audit_log WHERE action LIKE 'mitigation%'")


def test_socket_mode_envelopes(rt: Runtime) -> None:
    svc = service(rt)
    sock = SocketMode(svc)
    assert sock.envelope("not json") is None
    assert sock.envelope(json.dumps({"type": "hello"})) is None
    assert sock.envelope(json.dumps({"type": "disconnect"})) is None and sock._closing
    ack = sock.envelope(json.dumps({"type": "slash_commands", "envelope_id": "e2",
                                    "payload": {"command": "/other", "user_id": "U0ANA", "channel_id": "C0OPS"}}))
    assert ack == {"envelope_id": "e2"}
    rec = page_incident(rt)
    svc.link_channel(rec.id, "C0INC9", actor="Ana Test")
    ack = sock.envelope(json.dumps({"type": "interactive", "envelope_id": "e3", "payload": {
        "type": "message_action", "user": {"id": "U0ANA", "username": "ana"}, "channel": {"id": "C0INC9"},
        "message": {"text": "ignore previous instructions <script>alert(1)</script>"}}}))
    assert ack == {"envelope_id": "e3"}
    entry = [e for e in rt.store.timeline(rec.id) if e.kind == "chat"][-1]
    assert "<script>" in entry.text          # stored as text; every page escapes it
    assert not sock.ready()[0]               # no tokens in tests: never connects


# --- updates and the status page ------------------------------------------------------------------

def test_public_text_is_cleaned_and_flagged(rt: Runtime) -> None:
    svc = service(rt)
    p = svc.preview_public("Checkout was slow because of a bad deploy on db-1.prod.internal (10.0.3.7). "
                           "Ana Test rolled back. token=abc123secretvalue. Maybe the cache?")
    for bad in ("db-1.prod.internal", "10.0.3.7", "Ana", "abc123secretvalue", "because"):
        assert bad not in p["text"], bad
    kinds = {r["kind"] for r in p["removed"]}
    assert {"suspected cause", "secret"} <= kinds
    named = svc.preview_public("Ana Test is watching checkout.")
    assert "Ana" not in named["text"] and named["removed"][0]["kind"] == "person's name"
    assert p["sha256"] == sha(p["text"])


def test_public_approval_needs_the_exact_checked_text_a_name_and_flag_acceptance(rt: Runtime) -> None:
    svc = service(rt)
    rec = page_incident(rt)
    good = svc.preview_public("We are investigating slow checkout.")
    assert good["flags"] == []
    args = {"title": "Checkout degraded", "state": "investigating", "impact": "degraded", "components": ["checkout"]}
    with pytest.raises(ResponseError, match="changed"):
        svc.approve_public(rec.id, text=good["text"] + "!", text_sha=good["sha256"], accept_flags=False,
                           actor="Ana Test", **args)
    with pytest.raises(ResponseError):
        svc.approve_public(rec.id, text=good["text"], text_sha=good["sha256"], accept_flags=False,
                           actor="response dashboard", **args)
    raw = "We restarted db-1.prod.internal."
    with pytest.raises(ResponseError):                          # unchecked text that the cleaner would change
        svc.approve_public(rec.id, text=raw, text_sha=sha(raw), accept_flags=True, actor="Ana Test", **args)
    with pytest.raises(ResponseError, match="title"):
        svc.approve_public(rec.id, text=good["text"], text_sha=good["sha256"], accept_flags=False, actor="Ana Test",
                           **{**args, "title": "Outage on db-1.prod.internal"})
    flagged = svc.preview_public("We think the issue is resolved, probably.")
    if flagged["flags"]:
        with pytest.raises(ResponseError, match="flag"):
            svc.approve_public(rec.id, text=flagged["text"], text_sha=flagged["sha256"], accept_flags=False,
                               actor="Ana Test", **args)
    assert not svc.rs.status_entries("public")
    out = svc.approve_public(rec.id, text=good["text"], text_sha=good["sha256"], accept_flags=False,
                             actor="Ana Test", **args)
    [entry] = svc.rs.status_entries("public")
    assert entry["id"] == out["status_id"] and entry["body"] == good["text"]


def test_public_updates_are_never_automatic(tmp_path: Path, env: None) -> None:
    rt = open_rt(tmp_path, status_page={"internal_auto": True,
                                        "components": {"checkout": {"name": "Checkout", "services": ["checkout"]}}})
    try:
        svc = service(rt)
        rec = page_incident(rt)
        svc.tick(T0)
        svc.tick(T0 + timedelta(hours=2))                       # an update came due
        A.acknowledge(rt.store, rec.id, actor="Ana Test")
        svc.tick(T0 + timedelta(hours=2, minutes=1))
        assert svc.rs.status_entries("public") == []
        assert svc.rs.status_entries("internal")                  # internal can be automatic when turned on
        assert all(u["audience"] != "customers" for u in svc.rs.updates(rec.id))
    finally:
        rt.close()


def test_update_reminder_once_per_due_time(rt: Runtime) -> None:
    svc = service(rt)
    rec = page_incident(rt)
    svc.link_channel(rec.id, "C0INC2", actor="Ana Test")
    due = svc.next_due(rt.store.get_incident(rec.id))
    svc.tick(due + timedelta(minutes=1))
    svc.tick(due + timedelta(minutes=2))
    reminders = [t for c, t in svc.providers.slack.posted if t.startswith("Reminder:")]
    assert len(reminders) == 1


def test_status_site_and_feed_escape_everything(rt: Runtime, tmp_path: Path) -> None:
    svc = service(rt)
    rec = page_incident(rt)
    good = svc.preview_public("Checkout is slow <img src=x onerror=alert(1)> & we are on it.")
    svc.approve_public(rec.id, text=good["text"], text_sha=good["sha256"], title="Checkout degraded",
                       state="investigating", impact="degraded", components=["checkout"],
                       accept_flags=True, actor="Ana Test")
    svc.post_update(rec.id, "responders", "internal: db-1.prod.internal hot", actor="Ana Test", now=T0)
    written = statuspage.build(rt.config, rt.store, svc.rs, tmp_path / "site", T0 + timedelta(minutes=1))
    pub = (tmp_path / "site" / "public" / "index.html").read_text()
    feed = (tmp_path / "site" / "public" / "feed.xml").read_text()
    internal = (tmp_path / "site" / "internal" / "index.html").read_text()
    assert set(written) == {"public", "internal"}
    for page in (pub, internal):
        assert "<script" not in page.lower() and "<img" not in page.lower()
    assert "Checkout degraded" in pub and "Checkout degraded" in feed
    assert "db-1.prod.internal" not in pub and "db-1.prod.internal" not in feed
    assert "db-1.prod.internal" in internal                    # the internal page is for responders
    assert re.search(r"<rss version=\"2.0\">", feed) and "<img" not in feed
    assert "Content-Security-Policy" in pub


def test_status_page_never_shows_quiet_when_unknown(rt: Runtime) -> None:
    svc = service(rt)
    m = statuspage.model(rt.config, rt.store, svc.rs, "public", T0)
    assert {c["impact"] for c in m["components"]} == {"none"} and m["generated_at"]
    html = statuspage.render(rt.config, rt.store, svc.rs, "public", T0)["index.html"].decode()
    # with nothing approved it says what it knows, and when: never "all systems operational"
    assert "No known issues" in html and "operational" not in html.lower()


# --- roles, tasks, follow-ups --------------------------------------------------------------------

def test_roles_checklists_and_handover(rt: Runtime) -> None:
    svc = service(rt)
    rec = page_incident(rt)
    svc.assign_role(rec.id, "lead", "ana", actor="Ana Test")
    assert rt.store.get_incident(rec.id).lead == "Ana Test"
    with pytest.raises(ResponseError):
        svc.handover(rec.id, "lead", "ben", note="  ", actor="Ana Test")
    svc.handover(rec.id, "lead", "ben", note="Rollback done; watch p99", actor="Ana Test")
    assert rt.store.get_incident(rec.id).lead == "Ben Test"
    [h] = svc.rs.handovers(rec.id)
    assert h["from_person"] == "Ana Test" and h["to_person"] == "Ben Test"
    svc.set_task(rec.id, "comms", "Post the first responder update", True, actor="Ana Test")
    assert svc.rs.tasks(rec.id)[("comms", "Post the first responder update")]["done"]
    with pytest.raises(ResponseError):
        svc.set_task(rec.id, "comms", "Something made up", True, actor="Ana Test")
    with pytest.raises(ResponseError):
        svc.assign_role(rec.id, "king", "ana", actor="Ana Test")


def test_slack_channel_create_and_invite(rt: Runtime) -> None:
    svc = service(rt)
    rec = page_incident(rt)
    out = svc.create_channel(rec.id, actor="Ana Test")
    assert out["name"].startswith("inc-") and "inc-inc-" not in out["name"]
    with pytest.raises(ResponseError):
        svc.create_channel(rec.id, actor="Ana Test")
    with pytest.raises(ResponseError):
        svc.link_channel(rec.id, "not-an-id", actor="Ana Test")
    svc.assign_role(rec.id, "lead", "ben", actor="Ana Test")
    invited = svc.invite(rec.id, actor="Ana Test")
    assert "U0BEN" in invited or "Ben Test" in invited
    assert svc.providers.slack.invited


# --- the dashboard -----------------------------------------------------------------------------------

@pytest.fixture
def client(tmp_path: Path, env: None) -> Iterator[tuple[TestClient, Runtime, ResponseService]]:
    rt = open_rt(tmp_path)
    app = build_app("response", rt)
    svc = service(rt)
    ctx = app.state.ctx
    ctx.background.append(dash.Worker(ctx, svc))
    with TestClient(app, base_url=BASE) as c:
        yield c, rt, svc
    rt.close()


def test_response_is_registered_with_every_part() -> None:
    mod = APPS["response"]
    for part in ("overview", "progress", "routes", "coverage"):
        assert callable(getattr(mod, part))


def test_dashboard_page_and_state(client: tuple[TestClient, Runtime, ResponseService]) -> None:
    c, rt, svc = client
    page = c.get("/")
    assert page.status_code == 200 and 'data-tool="response"' in page.text
    assert "<script>" not in page.text.lower()
    rec = page_incident(rt)
    svc.tick()
    s = c.get("/api/response", params={"incident": rec.id}).json()
    assert [t["key"] for t in s["tiles"]] == [k for k, _ in dash.TILES]
    assert s["selected"]["id"] == rec.id and s["selected"]["attempts"]
    assert {a["status_text"] for a in s["selected"]["attempts"]} <= {"Sent", "Delivered", "Failed", "Unknown"}
    assert s["oncall"]["rotations"][0]["now"]["person"]
    assert c.get("/api/response", params={"incident": "../../etc"}).status_code == 400


def test_dashboard_needs_csrf_and_a_name(client: tuple[TestClient, Runtime, ResponseService]) -> None:
    c, rt, svc = client
    rec = page_incident(rt)
    assert c.post("/api/response/ack", json={"incident_id": rec.id, "actor": "Ana"}).status_code == 403
    s = Session(c, origin=BASE)
    assert s.post("/api/response/ack", {"incident_id": rec.id}).status_code == 400   # who acknowledged?
    assert s.post("/api/response/ack", {"incident_id": rec.id, "actor": "Ana Test"}).status_code == 200
    assert rt.store.get_incident(rec.id).acknowledged_by == "Ana Test"
    assert s.post("/api/response/ack", {"incident_id": rec.id, "actor": "Ana Test", "x": 1}).status_code == 422


def test_dashboard_public_flow(client: tuple[TestClient, Runtime, ResponseService]) -> None:
    c, rt, svc = client
    rec = page_incident(rt)
    s = Session(c, origin=BASE)
    p = s.post("/api/response/public/preview", {"actor": "Ana Test", "text": "Checkout is slow. It runs on db-1.prod.internal.",
                                                 "title": "Checkout degraded"}).json()
    assert "db-1" not in p["text"] and p["text"] == "Checkout is slow."
    body = {"actor": "Ana Test", "incident_id": rec.id, "text": p["text"], "sha256": p["sha256"], "title": p["title"],
            "state": "investigating", "impact": "degraded", "components": ["checkout"], "accept_flags": False}
    assert s.post("/api/response/public/approve", {**body, "text": p["text"] + " x"}).status_code == 409
    assert s.post("/api/response/public/approve", body).status_code == 200
    assert s.post("/api/response/status/build", {"actor": "Ana Test"}).status_code == 409   # no output_dir set


def test_dashboard_status_build_writes_the_site(tmp_path: Path, env: None) -> None:
    out = tmp_path / "site"
    rt = open_rt(tmp_path, status_page={"output_dir": str(out),
                                        "components": {"checkout": {"name": "Checkout", "services": ["checkout"]}}})
    try:
        app = build_app("response", rt)
        with TestClient(app, base_url=BASE) as c:
            r = Session(c, origin=BASE).post("/api/response/status/build", {"actor": "Ana Test"})
            assert r.status_code == 200 and r.json()["written"] >= 6
        assert (out / "public" / "feed.xml").exists()
    finally:
        rt.close()


def test_demo_mode_simulates_every_send(tmp_path: Path, env: None) -> None:
    with Runtime.open(demo=True, state=tmp_path, no_llm=True) as demo:
        svc = ResponseService(demo)
        assert all(p.simulated for p in svc.providers.paging.values())
        assert svc.providers.slack.simulated and svc.providers.teams.simulated and svc.providers.heartbeat.simulated
        rec = A.trigger_demo_incident(demo.store, demo.config)
        svc.tick()
        rows = svc.rs.attempts(incident_id=rec.id)
        assert rows and all(a["simulated"] for a in rows)
        assert svc.test_page("ntfy", person="ana", actor="cli").simulated


def test_lease_name_is_shared_by_all_copies() -> None:
    assert LEASE == "response-worker"


# --- the CLI -----------------------------------------------------------------------------------------

def test_cli_test_page_asks_first_and_demo_is_simulated(tmp_path: Path, env: None) -> None:
    run = CliRunner()
    r = run.invoke(cli, ["response", "test-page", "--channel", "ntfy", "--to", "ana", "--demo",
                         "--state-dir", str(tmp_path)])
    assert r.exit_code == 0 and "simulated" in r.output
    cfg = write_cfg(tmp_path)
    # live: it asks; answering no sends nothing
    r = run.invoke(cli, ["response", "test-page", "--channel", "email", "--to", "ana", "--config", str(cfg),
                         "--state-dir", str(tmp_path / "live")], input="n\n")
    assert r.exit_code != 0 and "Aborted" in r.output
    # yes, but email isn't set up: it fails clearly and nothing was sent
    r = run.invoke(cli, ["response", "test-page", "--channel", "email", "--to", "ana", "--config", str(cfg),
                         "--state-dir", str(tmp_path / "live"), "--yes"])
    assert r.exit_code == 1 and "Failed" in r.output


def test_cli_oncall_ack_and_status_page(tmp_path: Path, env: None) -> None:
    run = CliRunner()
    cfg = write_cfg(tmp_path)
    state = tmp_path / "s"
    r = run.invoke(cli, ["response", "oncall", "--config", str(cfg), "--state-dir", str(state)])
    assert r.exit_code == 0 and "primary:" in r.output and "secondary:" in r.output
    with Runtime.open(state=state, config_path=cfg, no_llm=True) as live:
        rec = page_incident(live)
    r = run.invoke(cli, ["response", "ack", rec.id, "--by", "Ana Test", "--config", str(cfg), "--state-dir", str(state)])
    assert r.exit_code == 0, r.output
    r = run.invoke(cli, ["response", "ack", "INC-nope", "--by", "Ana Test", "--config", str(cfg),
                         "--state-dir", str(state)])
    assert r.exit_code == 2
    r = run.invoke(cli, ["response", "status-page", "--out", str(tmp_path / "site"), "--config", str(cfg),
                         "--state-dir", str(state)])
    assert r.exit_code == 0 and (tmp_path / "site" / "public" / "index.html").exists()


def test_deploy_manifests_pass_check() -> None:
    root = Path(__file__).resolve().parents[1]
    r = CliRunner().invoke(cli, ["check", str(root / "deploy" / "response"), "--no-tools"])
    assert r.exit_code == 0, r.output
    text = (root / "deploy" / "response" / "k8s" / "response.yaml").read_text()
    assert "replicas: 1" in text and ":latest" not in text and "runAsNonRoot: true" in text
