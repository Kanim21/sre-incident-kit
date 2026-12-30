"""The Response service: escalation, roles, chat, updates and approvals.

The escalation loop (``tick``) is driven by a timer and keeps all of its state in SQLite:

* it pages only incidents whose severity is in ``response.page_severities`` (page by
  default), once per incident: repeat alerts attach to the open incident, so they never
  start a second escalation;
* each step pages its targets on every channel they have, then waits; a step where every
  send failed moves on at once. After the last step it starts again from the first
  ("re-page"), until someone acknowledges. Sending is not seeing: only an
  acknowledgment stops it;
* at most ``max_pages_per_hour`` pages go out; past that, pages are held and the hold is shown;
* timers survive a restart. One copy holds a lease and pages; a page is claimed in the
  database before it is sent, so two copies can never send the same page twice. A send
  that was cut off by a crash is shown as Unknown and is not repeated;
* if the clock jumps forward, only one step fires per tick and the next wait counts from
  now; if it jumps back, the current wait restarts instead of stretching.
"""

from __future__ import annotations

import hashlib
import os
import re
import socket
import uuid
from datetime import datetime, timedelta
from typing import Any

import httpx

from sre_kit import incidents as actions
from sre_kit.models import Severity
from sre_kit.response import oncall
from sre_kit.response.providers import (
    DELIVERED, FAILED, SENT, UNKNOWN, ChatError, Page, ProviderError, Providers, Result, address, plain,
)
from sre_kit.response.store import ResponseStore
from sre_kit.response.updates import (
    AUDIENCES, IMPACTS, PUBLIC_STATES, components_for, default_impact, draft, known_names, sanitize_public,
)
from sre_kit.store import IncidentRecord, iso, parse_ts, utcnow

LEASE = "response-worker"
LEASE_TTL = timedelta(seconds=60)
TICK_SECONDS = 10
SENDING_STALE = timedelta(minutes=2)
OUTBOX_GIVE_UP = 8
AUTHOR = "sre-kit response"
ROLES = {"lead": "Incident lead", "comms": "Communications", "ops": "Operations"}
CHECKLISTS = {
    "lead": ["Confirm the severity", "Assign communications and operations", "Agree when the next update is due",
             "Decide when it is resolved (a person resolves; the kit never does)", "Hand over or book the review"],
    "comms": ["Post the first responder update", "Send a manager update",
              "Draft the customer update and get it approved", "Keep each next update on time"],
    "ops": ["Read the Triage evidence", "Choose a fix in the Mitigation tool (it asks for confirmation)",
            "Note every change on the timeline", "Confirm recovery in Detection"],
}
SLACK_ID = re.compile(r"^[CG][A-Z0-9]{2,20}$")


class ResponseError(ValueError):
    """The action is not allowed, or its input is invalid (the message says why)."""


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _send_error(exc: Exception) -> Result:
    if isinstance(exc, ProviderError):
        return Result(FAILED, str(exc))
    if isinstance(exc, httpx.TimeoutException) and not isinstance(exc, httpx.ConnectTimeout):
        return Result(UNKNOWN, "no answer in time: it may or may not have been sent")
    if isinstance(exc, httpx.HTTPStatusError):
        return Result(FAILED, f"the provider refused it (HTTP {exc.response.status_code})")
    return Result(FAILED, f"couldn't reach the provider ({type(exc).__name__})")


class ResponseService:
    def __init__(self, rt: Any, providers: Providers | None = None, *, instance: str | None = None) -> None:
        self.rt = rt
        self.config = rt.config
        self.rc = rt.config.response
        self.store = rt.store
        self.rs = ResponseStore(rt.store)
        self.demo = bool(rt.demo)
        self.providers = providers or Providers.build(rt.config, demo=self.demo)
        self.instance = instance or f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:6]}"
        self._last_heartbeat: datetime | None = None

    # ------------------------------------------------------------------------------------------
    # the loop
    # ------------------------------------------------------------------------------------------

    def tick(self, now: datetime | None = None) -> dict[str, Any]:
        """One pass. Only the lease holder pages, sends queued messages and sends the heartbeat."""
        now = now or utcnow()
        if not self.rs.take_lease(LEASE, self.instance, LEASE_TTL, now):
            return {"leader": False, "holder": (self.rs.lease(LEASE) or {}).get("holder")}
        self._recover_sending(now)
        started = self._start_new(now)
        fired = self._run_escalations(now)
        self._refresh(now)
        flushed = self.flush(now)
        self._reminders(now)
        self._heartbeat(now)
        return {"leader": True, "started": started, "fired": fired, "flushed": flushed}

    def release(self) -> None:
        self.rs.release_lease(LEASE, self.instance)

    def pages(self, rec: IncidentRecord) -> bool:
        return rec.incident.severity in self.rc.page_severities

    def _start_new(self, now: datetime) -> list[str]:
        out = []
        for rec in self.store.list_incidents(limit=500):
            if rec.status != "open" or not self.pages(rec):
                continue
            state = "handed_off" if self.rc.handoff == "pagerduty" else "paging"
            if self.rs.start_escalation(rec.id, now, state=state):
                out.append(rec.id)
                self.store.audit("response.escalation", "started", actor=AUTHOR, incident_id=rec.id,
                                 severity=rec.incident.severity.value, handoff=self.rc.handoff)
                if state == "handed_off":
                    self._handoff(rec, "trigger", now)
        return out

    def _handoff(self, rec: IncidentRecord, action: str, now: datetime) -> None:
        pd = self.providers.pagerduty
        claim = f"{rec.id}:pagerduty:{action}"
        aid = self.rs.claim(claim, incident_id=rec.id, round_=1, step=0, person="pagerduty", channel="pagerduty",
                            now=now)
        if aid is None:
            return
        try:
            res = pd.event(action, rec.id, self._title(rec), severity="critical", source=rec.incident.service)
        except Exception as exc:  # noqa: BLE001 - recorded, never raised into the loop
            res = _send_error(exc)
        self.rs.finish_attempt(aid, res.status, res.detail, ref=res.ref, simulated=res.simulated)
        (self.rs.health_ok if res.status != FAILED else self.rs.health_fail)("pagerduty", res.detail, now)
        self.store.add_timeline(rec.id, "page", f"PagerDuty {action}: {res.status.capitalize()} ({res.detail})",
                                author=AUTHOR)

    def _run_escalations(self, now: datetime) -> list[str]:
        fired = []
        for esc in self.rs.escalations():
            try:
                rec = self.store.get_incident(esc["incident_id"])
            except KeyError:
                self.rs.update_escalation(esc["incident_id"], state="stopped", note="the incident no longer exists")
                continue
            if esc["state"] == "handed_off":
                if rec.status in ("acknowledged", "resolved"):
                    self._handoff(rec, "acknowledge" if rec.status == "acknowledged" else "resolve", now)
                    if rec.status == "resolved":
                        self.rs.update_escalation(rec.id, state="stopped", note="resolved; PagerDuty told")
                continue
            if esc["state"] != "paging":
                continue
            if rec.status != "open":
                who = rec.acknowledged_by if rec.status == "acknowledged" else rec.resolved_by
                state = "acknowledged" if rec.status == "acknowledged" else "stopped"
                self.rs.update_escalation(rec.id, state=state, next_at=None,
                                          note=f"{'acknowledged' if state == 'acknowledged' else 'resolved'} by {who}")
                self.store.add_timeline(rec.id, "page", f"Paging stopped: {rec.status} by {who}", author=AUTHOR)
                if self.rc.status_page.internal_auto:
                    self.post_update(rec.id, "responders", None, actor=AUTHOR, auto=True, now=now)
                continue
            if not self.pages(rec) and not esc["manual"]:
                self.rs.update_escalation(rec.id, state="stopped", next_at=None,
                                          note=f"severity is now {rec.incident.severity.value}: paging stopped")
                self.store.add_timeline(rec.id, "page", "Paging stopped: severity lowered", author=AUTHOR)
                continue
            next_at = parse_ts(esc["next_at"]) if esc["next_at"] else now
            last = parse_ts(esc["last_fired_at"]) if esc["last_fired_at"] else None
            if last is not None and now < last - timedelta(seconds=60):
                next_at = now + timedelta(seconds=esc["wait_seconds"])
                self.rs.update_escalation(rec.id, next_at=next_at, last_fired_at=now,
                                          note="the clock moved back; the current wait restarted")
                continue
            if now >= next_at:
                self._fire(esc, rec, now)
                fired.append(rec.id)
        return fired

    def _overrides(self, now: datetime) -> list[oncall.Override]:
        return self.rs.overrides(now=now)

    def _title(self, rec: IncidentRecord, test: bool = False) -> str:
        inc = rec.incident
        return plain(f"{'[TEST] ' if test else ''}[{inc.severity.value.upper()}] {inc.service}: {inc.alertname}", 200)

    def incident_url(self, incident_id: str) -> str | None:
        base = (self.rc.console_url or "").rstrip("/")
        return f"{base}/response/?incident={incident_id}&tile=paging" if base else None

    def _page_for(self, rec: IncidentRecord, channel: str, to: str, now: datetime) -> Page:
        inc = rec.incident
        mins = int((now - rec.created_at).total_seconds() // 60)
        how = "Acknowledge in the Response tool, with /incident ack in Slack, or `sre-kit response ack " + rec.id + "`."
        return Page(channel, to, self._title(rec),
                    plain(f"{inc.summary or inc.alertname}. Incident {rec.id}, open {mins} min. {how}", 1500),
                    rec.id, self.incident_url(rec.id))

    def _fire(self, esc: dict[str, Any], rec: IncidentRecord, now: datetime) -> None:
        steps = self.rc.escalation
        if not steps:
            self.rs.update_escalation(rec.id, state="no_policy", next_at=None,
                                      note="no escalation policy: set response.escalation (nobody was paged)")
            self.store.add_timeline(rec.id, "page", "Not paged: no escalation policy is set up", author=AUTHOR)
            return
        sent_hour = self.rs.pages_since(now - timedelta(hours=1))
        if sent_hour >= self.rc.max_pages_per_hour:
            note = f"held: {sent_hour} pages in the last hour (limit {self.rc.max_pages_per_hour})"
            if esc["note"] != note:
                self.store.audit("response.rate_limit", "held", actor=AUTHOR, incident_id=rec.id, pages=sent_hour)
            self.rs.update_escalation(rec.id, next_at=now + timedelta(seconds=60), note=note)
            return
        i, rnd = int(esc["step"]) % len(steps), int(esc["round"])
        step = steps[i]
        people, empty = oncall.resolve_targets(self.rc, step.targets, now, self._overrides(now))
        lines, ok, base = [], False, f"{rec.id}:{rnd}:{i}"
        if not people:
            self.rs.claim(f"{base}:nobody", incident_id=rec.id, round_=rnd, step=i, person=None, channel=None, now=now,
                          status=FAILED, detail="nobody to page: " + "; ".join(empty))
            lines.append("nobody to page (" + "; ".join(empty) + ")")
        for p in people:
            person = self.rc.people[p]
            parts = []
            for ch in person.channels:
                aid = self.rs.claim(f"{base}:{p}:{ch}", incident_id=rec.id, round_=rnd, step=i, person=p, channel=ch,
                                    now=now)
                if aid is None:  # another copy (or an earlier pass) already sent this one
                    ok = True
                    parts.append(f"{ch}: already sent")
                    continue
                res = self._deliver(ch, person, lambda to, ch=ch: self._page_for(rec, ch, to, now), now)
                self.rs.finish_attempt(aid, res.status, res.detail, ref=res.ref, simulated=res.simulated)
                ok = ok or res.status != FAILED
                parts.append(f"{ch}: {res.status.capitalize()}")
            lines.append(f"{person.name} ({', '.join(parts) or 'no channels'})")
        nxt, nrnd = i + 1, rnd
        if nxt >= len(steps):
            nxt, nrnd = 0, rnd + 1
        wait = step.wait_minutes * 60 if ok else (60 if nxt == 0 else 0)
        note = (f"step {i + 1} paged; waiting {step.wait_minutes} min for an acknowledgment" if ok
                else f"step {i + 1}: every page failed; moving on")
        self.rs.update_escalation(rec.id, step=nxt, round=nrnd, next_at=now + timedelta(seconds=wait), last_fired_at=now,
                                  wait_seconds=wait, note=note)
        self.store.add_timeline(rec.id, "page", f"Paging step {i + 1}" + (f" (round {rnd})" if rnd > 1 else "") + ": "
                                + "; ".join(lines), author=AUTHOR)

    def _deliver(self, channel: str, person: Any, make: Any, now: datetime, *, test: bool = False) -> Result:
        prov = self.providers.paging.get(channel)
        to = address(person, channel)
        if prov is None:
            res = Result(FAILED, f"no provider for {channel}")
        elif not to:
            res = Result(FAILED, f"{person.name} has no {channel} contact set")
        else:
            try:
                res = prov.send(make(to))
            except Exception as exc:  # noqa: BLE001
                res = _send_error(exc)
        (self.rs.health_ok if res.status in (SENT, DELIVERED) else self.rs.health_fail)(channel, res.detail, now,
                                                                                         test=test)
        return res

    def _recover_sending(self, now: datetime) -> None:
        for a in self.rs.attempts(status="sending", limit=100):
            if parse_ts(a["created_at"]) < now - SENDING_STALE:
                self.rs.finish_attempt(a["id"], UNKNOWN, "the sender stopped while sending (a restart?): it may or "
                                       "may not have gone out, so it is not sent again")

    def _refresh(self, now: datetime) -> None:
        for a in self.rs.attempts(status=SENT, limit=50):
            if not a["ref"] or a["simulated"] or a["channel"] not in ("sms", "voice"):
                continue
            created, updated = parse_ts(a["created_at"]), parse_ts(a["updated_at"])
            if created < now - timedelta(hours=1) or updated > now - timedelta(seconds=30):
                continue
            prov = self.providers.paging.get(a["channel"])
            try:
                res = prov.refresh(a["ref"], a["channel"]) if prov else None
            except Exception:  # noqa: BLE001 - a status check that fails changes nothing
                res = None
            if res is not None and res.status != a["status"]:
                self.rs.finish_attempt(a["id"], res.status, res.detail, ref=a["ref"])
            else:
                self.rs.finish_attempt(a["id"], a["status"], a["detail"] or "", ref=a["ref"])

    # ------------------------------------------------------------------------------------------
    # chat outbox (messages wait here when the chat service is down)
    # ------------------------------------------------------------------------------------------

    def _chat(self, platform: str) -> Any:
        return self.providers.slack if platform == "slack" else self.providers.teams

    def flush(self, now: datetime | None = None) -> int:
        now = now or utcnow()
        n = 0
        for item in self.rs.outbox(status="queued", due=now, limit=50):
            sender = self._chat(item["platform"])
            try:
                ok_ready, why = sender.ready()
                if not ok_ready:
                    raise ChatError(f"{item['platform']} is not set up ({why})")
                if item["platform"] == "slack" and not item["target"]:
                    raise ChatError("no Slack channel to post to")
                sender.post(item["target"], item["text"])
            except ChatError as exc:
                self.rs.outbox_result(item["id"], ok=False, error=str(exc), now=now, give_up_after=OUTBOX_GIVE_UP)
                self.rs.health_fail(item["platform"], str(exc), now)
                continue
            except Exception as exc:  # noqa: BLE001
                self.rs.outbox_result(item["id"], ok=False, error=type(exc).__name__, now=now,
                                      give_up_after=OUTBOX_GIVE_UP)
                self.rs.health_fail(item["platform"], type(exc).__name__, now)
                continue
            self.rs.outbox_result(item["id"], ok=True, error=None, now=now, give_up_after=OUTBOX_GIVE_UP,
                                  simulated=bool(getattr(sender, "simulated", False)))
            self.rs.health_ok(item["platform"], "posted", now)
            n += 1
        return n

    def queue_chat(self, platform: str, kind: str, text: str, *, target: str | None, incident_id: str | None,
                   now: datetime | None = None) -> dict[str, Any]:
        """Queue a chat message and try to send it now; if the chat service is down it waits in the queue."""
        now = now or utcnow()
        item_id = self.rs.enqueue(platform, kind, plain(text, 3500), target=target, incident_id=incident_id, now=now)
        self.flush(now)
        return self.rs.outbox_item(item_id)

    # ------------------------------------------------------------------------------------------
    # reminders and heartbeat
    # ------------------------------------------------------------------------------------------

    def next_due(self, rec: IncidentRecord) -> datetime | None:
        if rec.status == "resolved":
            return None
        return rec.next_update_at or rec.created_at + timedelta(minutes=self.rc.update_interval_minutes)

    def _reminders(self, now: datetime) -> None:
        for rec in self.store.list_incidents(limit=200):
            due = self.next_due(rec)
            if due is None or now < due:
                continue
            key = f"resp_reminded:{rec.id}"
            if self.store.get_meta(key) == iso(due):
                continue
            self.store.set_meta(key, iso(due))
            if self.rc.status_page.internal_auto:
                self.post_update(rec.id, "responders", None, actor=AUTHOR, auto=True, now=now)
                continue
            ch = self.rs.channel(rec.id, "slack")
            if ch:
                self.queue_chat("slack", "reminder", f"Reminder: an update on {rec.id} was due at "
                                f"{due.strftime('%H:%M UTC')}. Post one with /incident update.",
                                target=ch["channel_id"], incident_id=rec.id, now=now)

    def _heartbeat(self, now: datetime) -> None:
        hb = self.providers.heartbeat
        ok, why = hb.ready()
        if not ok:
            return
        if self._last_heartbeat and now - self._last_heartbeat < timedelta(seconds=self.rc.heartbeat.interval_seconds):
            return
        self._last_heartbeat = now
        try:
            res = hb.ping()
            self.rs.health_ok("heartbeat", res.detail, now)
        except Exception as exc:  # noqa: BLE001
            self.rs.health_fail("heartbeat", _send_error(exc).detail, now)

    # ------------------------------------------------------------------------------------------
    # person actions on paging
    # ------------------------------------------------------------------------------------------

    def acknowledge(self, incident_id: str, *, actor: str, now: datetime | None = None) -> IncidentRecord:
        now = now or utcnow()
        try:
            rec = actions.acknowledge(self.store, incident_id, actor=actor)
        except actions.ActionError as exc:
            raise ResponseError(str(exc)) from None
        esc = self.rs.escalation(rec.id)
        if esc and esc["state"] == "paging":
            self.rs.update_escalation(rec.id, state="acknowledged", next_at=None, note=f"acknowledged by {actor}")
            self.store.add_timeline(rec.id, "page", f"Paging stopped: acknowledged by {actor}", author=AUTHOR)
        elif esc and esc["state"] == "handed_off":
            self._handoff(rec, "acknowledge", now)
        return rec

    def _paging(self, incident_id: str) -> dict[str, Any]:
        esc = self.rs.escalation(incident_id)
        if not esc or esc["state"] != "paging":
            raise ResponseError("this incident is not being paged")
        return esc

    def escalate_now(self, incident_id: str, *, actor: str, now: datetime | None = None) -> None:
        now = now or utcnow()
        self._paging(incident_id)
        self.rs.update_escalation(incident_id, next_at=now, note=f"{actor} asked to escalate now")
        self.store.audit("response.escalate_now", "ok", actor=actor, incident_id=incident_id)
        self.tick(now)

    def repage(self, incident_id: str, *, actor: str, now: datetime | None = None) -> None:
        """Page again from the first step (as a new round)."""
        now = now or utcnow()
        rec = self.store.get_incident(incident_id)
        if rec.status == "resolved":
            raise ResponseError("this incident is resolved")
        if rec.status == "acknowledged":
            raise ResponseError("someone already acknowledged it; paging again needs it unacknowledged "
                                "(use 'Page anyway' to page for help)")
        esc = self._paging(incident_id)
        self.rs.update_escalation(incident_id, step=0, round=int(esc["round"]) + 1, next_at=now,
                                  note=f"{actor} asked to page again from the first step")
        self.store.audit("response.repage", "ok", actor=actor, incident_id=incident_id)
        self.tick(now)

    def page_anyway(self, incident_id: str, *, actor: str, now: datetime | None = None) -> None:
        """Page for an incident whose severity would not page by itself (a person decides)."""
        now = now or utcnow()
        rec = self.store.get_incident(incident_id)
        if rec.status == "resolved":
            raise ResponseError("this incident is resolved")
        esc = self.rs.escalation(incident_id)
        if esc and esc["state"] == "paging":
            raise ResponseError("this incident is already being paged")
        if rec.status == "acknowledged":
            self.store.update_incident(rec.id, status="open", acknowledged_at=None, acknowledged_by=None)
            self.store.add_timeline(rec.id, "page", f"{actor} asked for more help: paging again", author=actor)
        if esc:
            self.rs.update_escalation(incident_id, state="paging", step=0, round=int(esc["round"]) + 1, next_at=now,
                                      manual=1, note=f"paged by hand by {actor}")
        else:
            self.rs.start_escalation(incident_id, now, manual=True, note=f"paged by hand by {actor}")
        self.store.audit("response.page_anyway", "ok", actor=actor, incident_id=incident_id,
                         severity=rec.incident.severity.value)
        self.tick(now)

    def retry_attempt(self, attempt_id: int, *, actor: str, now: datetime | None = None) -> dict[str, Any]:
        now = now or utcnow()
        a = self.rs.attempt(attempt_id)
        if a["status"] != FAILED or not a["person"] or a["person"] not in self.rc.people or a["test"]:
            raise ResponseError("only a failed page to a configured person can be retried")
        rec = self.store.get_incident(a["incident_id"])
        if rec.status != "open":
            raise ResponseError(f"the incident is {rec.status}: no need to page again")
        aid = self.rs.claim(f"{a['claim']}:retry:{uuid.uuid4().hex[:8]}", incident_id=rec.id, round_=a["round"],
                            step=a["step"], person=a["person"], channel=a["channel"], now=now)
        person = self.rc.people[a["person"]]
        res = self._deliver(a["channel"], person, lambda to: self._page_for(rec, a["channel"], to, now), now)
        self.rs.finish_attempt(aid, res.status, res.detail, ref=res.ref, simulated=res.simulated)
        self.store.add_timeline(rec.id, "page", f"{actor} retried a page to {person.name} by {a['channel']}: "
                                f"{res.status.capitalize()}", author=actor)
        return self.rs.attempt(aid)

    def retry_message(self, item_id: int, *, actor: str, now: datetime | None = None) -> dict[str, Any]:
        now = now or utcnow()
        item = self.rs.outbox_item(item_id)
        if item["status"] != "failed":
            raise ResponseError("only a failed message can be retried")
        self.rs.retry_outbox(item_id, now)
        self.store.audit("response.retry_message", "ok", actor=actor, incident_id=item["incident_id"], item=item_id)
        self.flush(now)
        return self.rs.outbox_item(item_id)

    # ------------------------------------------------------------------------------------------
    # test page: one clearly labeled test, only when a person runs it
    # ------------------------------------------------------------------------------------------

    def test_page(self, channel: str, *, person: str | None, actor: str, now: datetime | None = None) -> Result:
        now = now or utcnow()
        label = (f"[TEST] sre-kit test message from {actor} at {now.strftime('%H:%M UTC')}. "
                 "No action needed: this checks that the channel works.")
        claim = f"test:{uuid.uuid4().hex}"
        if channel in ("ntfy", "email", "sms", "voice"):
            if not person or person not in self.rc.people:
                raise ResponseError("name the person to send the test to (a key under response.people)")
            p = self.rc.people[person]
            aid = self.rs.claim(claim, incident_id=None, round_=None, step=None, person=person, channel=channel,
                                now=now, test=True)
            res = self._deliver(channel, p, lambda to: Page(channel, to, "[TEST] sre-kit test page", label, test=True),
                                now, test=True)
            self.rs.finish_attempt(aid, res.status, res.detail, ref=res.ref, simulated=res.simulated)
        elif channel == "pagerduty":
            aid = self.rs.claim(claim, incident_id=None, round_=None, step=None, person="pagerduty",
                                channel="pagerduty", now=now, test=True)
            try:
                res = self.providers.pagerduty.event("trigger", f"sre-kit-test-{claim[-8:]}", label, severity="info")
            except Exception as exc:  # noqa: BLE001
                res = _send_error(exc)
            self.rs.finish_attempt(aid, res.status, res.detail, ref=res.ref, simulated=res.simulated)
            (self.rs.health_ok if res.status == SENT else self.rs.health_fail)("pagerduty", res.detail, now, test=True)
        elif channel in ("slack", "teams"):
            target = None
            if channel == "slack":
                target = self.rc.slack.announce_channel or next(iter(self.rc.slack.allowed_channels), None)
                if not target:
                    raise ResponseError("set response.slack.announce_channel (where the test goes)")
            sender = self._chat(channel)
            try:
                ok, why = sender.ready()
                if not ok:
                    raise ChatError(why)
                sender.post(target, label)
                res = Result(SENT, "posted" + (" (simulated)" if getattr(sender, "simulated", False) else ""),
                             simulated=bool(getattr(sender, "simulated", False)))
            except ChatError as exc:
                res = Result(FAILED, str(exc))
            (self.rs.health_ok if res.status == SENT else self.rs.health_fail)(channel, res.detail, now, test=True)
        elif channel == "heartbeat":
            try:
                ok, why = self.providers.heartbeat.ready()
                if not ok:
                    raise ProviderError(why)
                res = self.providers.heartbeat.ping()
            except Exception as exc:  # noqa: BLE001
                res = _send_error(exc)
            (self.rs.health_ok if res.status == SENT else self.rs.health_fail)("heartbeat", res.detail, now, test=True)
        else:
            raise ResponseError("channel must be ntfy, email, sms, voice, pagerduty, slack, teams or heartbeat")
        self.store.audit("response.test_page", res.status, actor=actor, channel=channel, person=person,
                         simulated=res.simulated)
        return res

    # ------------------------------------------------------------------------------------------
    # on-call changes
    # ------------------------------------------------------------------------------------------

    def _person(self, key: str) -> str:
        if key not in self.rc.people:
            raise ResponseError(f"{key!r} is not in response.people")
        return key

    def _rotation(self, key: str) -> str:
        if key not in self.rc.rotations:
            raise ResponseError(f"{key!r} is not a rotation")
        return key

    @staticmethod
    def _span(start: datetime, end: datetime) -> None:
        if end <= start:
            raise ResponseError("the end must be after the start")
        if end - start > timedelta(days=60):
            raise ResponseError("an override can last at most 60 days")

    def add_override(self, rotation: str, person: str, start: datetime, end: datetime, *, reason: str,
                     actor: str) -> int:
        self._rotation(rotation)
        self._person(person)
        self._span(start, end)
        oid = self.rs.add_override(rotation, person, start, end, reason=plain(reason, 200), by=actor)
        self.store.audit("response.override", "added", actor=actor, rotation=rotation, person=person,
                         start=iso(start), end=iso(end))
        return oid

    def add_swap(self, rotation: str, a: str, a_start: datetime, a_end: datetime, b: str, b_start: datetime,
                 b_end: datetime, *, reason: str, actor: str) -> str:
        """``a`` covers [a_start, a_end) and ``b`` covers [b_start, b_end): two people trade shifts."""
        self._rotation(rotation)
        self._person(a)
        self._person(b)
        if a == b:
            raise ResponseError("a swap needs two different people")
        self._span(a_start, a_end)
        self._span(b_start, b_end)
        sid = self.rs.add_swap(rotation, (a, a_start, a_end), (b, b_start, b_end), reason=plain(reason, 200), by=actor)
        self.store.audit("response.swap", "added", actor=actor, rotation=rotation, a=a, b=b)
        return sid

    def cancel_override(self, override_id: int, *, actor: str) -> None:
        self.rs.cancel_override(override_id, actor)
        self.store.audit("response.override", "cancelled", actor=actor, override=override_id)

    # ------------------------------------------------------------------------------------------
    # roles, checklists, hand-overs
    # ------------------------------------------------------------------------------------------

    def display(self, who: str) -> str:
        """A person key becomes their name; anything else must be a plain name."""
        if who in self.rc.people:
            return self.rc.people[who].name
        if not actions.ACTOR.match(who or ""):
            raise ResponseError("names use letters, digits, spaces and . @ ' - (up to 64)")
        return who.strip()

    def assign_role(self, incident_id: str, role: str, who: str, *, actor: str) -> None:
        if role not in ROLES:
            raise ResponseError(f"role must be one of {', '.join(ROLES)}")
        rec = self.store.get_incident(incident_id)
        name = self.display(who)
        old = self.rs.roles(rec.id).get(role)
        self.rs.set_role(rec.id, role, name, actor)
        if role == "lead":
            self.store.update_incident(rec.id, lead=name)
        verb = f"changed from {old['person']} to {name}" if old and old["person"] != name else f"assigned to {name}"
        self.store.add_timeline(rec.id, "role", f"{ROLES[role]} {verb} by {actor}", author=actor)
        self.store.audit("response.role", "ok", actor=actor, incident_id=rec.id, role=role)

    def handover(self, incident_id: str, role: str, to: str, note: str, *, actor: str) -> None:
        if role not in ROLES:
            raise ResponseError(f"role must be one of {', '.join(ROLES)}")
        note = plain(" ".join((note or "").split()), 2000)
        if not note:
            raise ResponseError("write a hand-over note: what is done, what is next, what to watch")
        rec = self.store.get_incident(incident_id)
        name = self.display(to)
        old = self.rs.roles(rec.id).get(role)
        self.rs.add_handover(rec.id, role, old["person"] if old else None, name, note, actor)
        self.rs.set_role(rec.id, role, name, actor)
        if role == "lead":
            self.store.update_incident(rec.id, lead=name)
        self.store.add_timeline(rec.id, "handover", f"{ROLES[role]} handed over from "
                                f"{old['person'] if old else 'nobody'} to {name}: {note}", author=actor)

    def set_task(self, incident_id: str, role: str, item: str, done: bool, *, actor: str) -> None:
        if item not in CHECKLISTS.get(role, []):
            raise ResponseError("unknown checklist item")
        self.store.get_incident(incident_id)
        self.rs.set_task(incident_id, role, item, done, actor)

    # ------------------------------------------------------------------------------------------
    # Slack and Teams
    # ------------------------------------------------------------------------------------------

    def _slack_ready(self) -> Any:
        s = self.providers.slack
        ok, why = s.ready()
        if not ok:
            raise ResponseError(f"Slack is not set up: {why}")
        return s

    def create_channel(self, incident_id: str, *, actor: str) -> dict[str, Any]:
        rec = self.store.get_incident(incident_id)
        if self.rs.channel(rec.id, "slack"):
            raise ResponseError("this incident already has a Slack channel")
        s = self._slack_ready()
        name = re.sub(r"[^a-z0-9_-]+", "-", (self.rc.slack.channel_prefix + re.sub(r"^inc-", "", rec.id.lower()))).strip("-")[:80]
        try:
            cid, cname = s.create_channel(name)
        except ChatError as exc:
            raise ResponseError(f"couldn't create the channel: {exc}") from None
        if not SLACK_ID.match(cid):
            raise ResponseError("Slack returned no channel id")
        self.rs.set_channel(rec.id, "slack", cid, cname, created=True, by=actor, simulated=s.simulated)
        self.store.add_timeline(rec.id, "chat", f"Slack channel #{cname} created by {actor}", author=actor)
        self.queue_chat("slack", "intro", f"Incident {rec.id}: {rec.incident.service}, {rec.incident.severity.value}. "
                        f"{rec.incident.summary or rec.incident.alertname}. Use /incident here to acknowledge, set the "
                        "lead, post updates and resolve. Changes to live systems are approved only in the Mitigation "
                        "tool.", target=cid, incident_id=rec.id)
        invited = self.invite(rec.id, actor=actor)
        return {"channel_id": cid, "name": cname, "invited": invited, "simulated": s.simulated}

    def link_channel(self, incident_id: str, channel_id: str, *, actor: str) -> dict[str, Any]:
        rec = self.store.get_incident(incident_id)
        if not SLACK_ID.match(channel_id or ""):
            raise ResponseError("a Slack channel id looks like C0123ABCD (channel details → About)")
        s = self._slack_ready()
        try:
            name = s.channel_info(channel_id)
        except ChatError as exc:
            raise ResponseError(f"couldn't read that channel: {exc}") from None
        self.rs.set_channel(rec.id, "slack", channel_id, name, created=False, by=actor, simulated=s.simulated)
        self.store.add_timeline(rec.id, "chat", f"Slack channel #{name} linked by {actor}", author=actor)
        return {"channel_id": channel_id, "name": name, "simulated": s.simulated}

    def responders(self, incident_id: str, now: datetime | None = None) -> list[str]:
        """Configured people working this incident: role holders and whoever is on call for the first step."""
        now = now or utcnow()
        keys = []
        names = {r["person"] for r in self.rs.roles(incident_id).values()}
        for key, p in self.rc.people.items():
            if p.name in names or key in names:
                keys.append(key)
        if self.rc.escalation:
            on, _ = oncall.resolve_targets(self.rc, self.rc.escalation[0].targets, now, self._overrides(now))
            keys += [k for k in on if k not in keys]
        return keys

    def invite(self, incident_id: str, *, actor: str) -> list[str]:
        ch = self.rs.channel(incident_id, "slack")
        if not ch:
            raise ResponseError("create or link a Slack channel first")
        s = self._slack_ready()
        people = [k for k in self.responders(incident_id) if self.rc.people[k].slack_user]
        users = [self.rc.people[k].slack_user for k in people]
        if not users:
            return []
        try:
            s.invite(ch["channel_id"], users)
        except ChatError as exc:
            if "already_in_channel" not in str(exc):
                raise ResponseError(f"couldn't invite: {exc}") from None
        names = [self.rc.people[k].name for k in people]
        self.store.add_timeline(incident_id, "chat", f"Invited to Slack by {actor}: {', '.join(names)}", author=actor)
        return names

    def record_message(self, incident_id: str, text: str, *, author: str, source: str) -> int:
        """Put a chosen chat message on the incident timeline (stored as text, never as markup or a command)."""
        rec = self.store.get_incident(incident_id)
        text = plain(text, 3000).strip()
        if not text:
            raise ResponseError("the message is empty")
        who = actions.actor_name(author, "chat user")
        tid = self.store.add_timeline(rec.id, "chat", text, author=who, data={"source": source})
        self.store.audit("response.record_message", "ok", actor=who, incident_id=rec.id, source=source)
        return tid

    # ------------------------------------------------------------------------------------------
    # updates
    # ------------------------------------------------------------------------------------------

    def lead_name(self, rec: IncidentRecord) -> str | None:
        return rec.lead or (self.rs.roles(rec.id).get("lead") or {}).get("person")

    def draft(self, incident_id: str, audience: str, now: datetime | None = None) -> str:
        if audience not in AUDIENCES:
            raise ResponseError(f"audience must be one of {', '.join(AUDIENCES)}")
        now = now or utcnow()
        rec = self.store.get_incident(incident_id)
        nxt = now + timedelta(minutes=self.rc.update_interval_minutes)
        return draft(self.config, self.store, rec, audience, now=now, lead_name=self.lead_name(rec), next_due=nxt)

    def post_update(self, incident_id: str, audience: str, text: str | None, *, actor: str, auto: bool = False,
                    now: datetime | None = None) -> dict[str, Any]:
        """Post a responder or manager update (customer updates go through ``approve_public``)."""
        if audience not in ("responders", "managers"):
            raise ResponseError("customer updates need approval of the exact text: use the public update form")
        now = now or utcnow()
        rec = self.store.get_incident(incident_id)
        text = plain((text if text is not None else self.draft(rec.id, audience, now)).strip(), 4000)
        if not text:
            raise ResponseError("the update is empty")
        uid = self.rs.add_update(rec.id, audience, text, status="posted", flags=[], by=actor, auto=auto)
        sent: list[str] = []
        if audience == "responders":
            ch = self.rs.channel(rec.id, "slack")
            if ch:
                self.queue_chat("slack", "update", f"Update on {rec.id}: {text}", target=ch["channel_id"],
                                incident_id=rec.id, now=now)
                sent.append("incident channel")
            # every responder update also goes on the internal status page
            state = {"open": "investigating", "acknowledged": "identified", "resolved": "resolved"}[rec.status]
            self.rs.add_status(kind="incident", visibility="internal", incident_id=rec.id,
                               title=f"{rec.incident.service}: {rec.incident.alertname}", body=text, state=state,
                               impact=default_impact(rec), components=components_for(self.config, rec.incident.service),
                               by=actor, update_id=uid)
            sent.append("internal status page")
        else:
            if self.rc.slack.announce_channel:
                self.queue_chat("slack", "update", f"Manager update on {rec.id}: {text}",
                                target=self.rc.slack.announce_channel, incident_id=rec.id, now=now)
                sent.append("Slack announcements")
            if self.rc.teams.enabled or self.demo:
                self.queue_chat("teams", "update", f"Update on {rec.id}: {text}", target=None, incident_id=rec.id,
                                now=now)
                sent.append("Teams")
        self.store.update_incident(rec.id, next_update_at=now + timedelta(minutes=self.rc.update_interval_minutes))
        self.store.add_timeline(rec.id, "update", f"{audience.capitalize()} update"
                                + (" (automatic)" if auto else "") + f": {text}", author=actor)
        return {"id": uid, "sent_to": sent}

    def preview_public(self, text: str, incident_id: str | None = None) -> dict[str, Any]:
        """What the public page would show, what was removed, and what needs a person's check."""
        comps = [c.name for c in self.rc.status_page.components.values()]
        res = sanitize_public(text or "", known_names(self.config, self.store), component_names=comps)
        out = res.as_dict()
        out["sha256"] = sha(res.text)
        return out

    def _approve_checks(self, text: str, text_sha: str, accept_flags: bool, actor: str) -> dict[str, Any]:
        if not actions.ACTOR.match(actor or "") or actor in ("response dashboard", AUTHOR):
            raise ResponseError("enter your name: a person approves every public update")
        if not text.strip():
            raise ResponseError("the update is empty")
        if sha(text) != text_sha:
            raise ResponseError("the text changed after it was checked: check it again, then approve what you see")
        again = self.preview_public(text)
        if again["text"] != text:
            raise ResponseError("the text still contains something that can't be public: check it again")
        if again["flags"] and not accept_flags:
            raise ResponseError(f"{len(again['flags'])} flagged item(s): read them and confirm you accept them")
        return again

    def approve_public(self, incident_id: str, *, text: str, text_sha: str, title: str, state: str, impact: str,
                       components: list[str], accept_flags: bool, actor: str) -> dict[str, Any]:
        """Publish one customer update, exactly as the person saw it, to the public status page."""
        rec = self.store.get_incident(incident_id)
        if state not in PUBLIC_STATES or impact not in IMPACTS:
            raise ResponseError("choose a state and an impact")
        comps = [c for c in components if c in self.rc.status_page.components]
        if not comps and self.rc.status_page.components:
            raise ResponseError("choose at least one component")
        title_check = self.preview_public(title)
        if not title.strip() or title_check["text"].rstrip(".") != title.strip().rstrip("."):
            raise ResponseError("the title can't be public as written: check it with the text")
        checked = self._approve_checks(text, text_sha, accept_flags, actor)
        uid = self.rs.add_update(rec.id, "customers", text, status="published", flags=checked["flags"], by=actor,
                                 approved=True)
        sid = self.rs.add_status(kind="incident", visibility="public", incident_id=rec.id, title=title.strip(),
                                 body=text, state=state, impact=impact, components=comps, by=actor, update_id=uid)
        self.store.update_incident(rec.id, next_update_at=utcnow() + timedelta(minutes=self.rc.update_interval_minutes))
        self.store.add_timeline(rec.id, "update", f"Public update approved by {actor} ({state}): {text}", author=actor)
        self.store.audit("response.public_update", "approved", actor=actor, incident_id=rec.id, update=uid,
                         flags=len(checked["flags"]), sha256=text_sha)
        return {"update_id": uid, "status_id": sid}

    def add_maintenance(self, *, title: str, body: str, components: list[str], starts: datetime, ends: datetime,
                        visibility: str, text_sha: str | None, accept_flags: bool, actor: str) -> int:
        if visibility not in ("public", "internal"):
            raise ResponseError("visibility is public or internal")
        if ends <= starts:
            raise ResponseError("the end must be after the start")
        comps = [c for c in components if c in self.rc.status_page.components]
        if visibility == "public":
            if self.preview_public(title)["text"].rstrip(".") != title.strip().rstrip("."):
                raise ResponseError("the title can't be public as written")
            self._approve_checks(body, text_sha or "", accept_flags, actor)
        sid = self.rs.add_status(kind="maintenance", visibility=visibility, incident_id=None, title=plain(title, 200),
                                 body=plain(body, 4000), state="scheduled", impact="maintenance", components=comps,
                                 by=actor, starts_at=starts, ends_at=ends)
        self.store.audit("response.maintenance", "added", actor=actor, visibility=visibility, status=sid)
        return sid


def severity_pages(rc: Any, sev: Severity) -> bool:
    return sev in rc.page_severities
