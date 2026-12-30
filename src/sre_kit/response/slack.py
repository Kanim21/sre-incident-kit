"""Slack ``/incident`` commands over Socket Mode (no public address needed).

Every command is checked against the config: the user must be in
``response.slack.allowed_users`` and the channel must be in ``allowed_channels`` or be a
channel linked to an incident. Command text is untrusted: it is parsed into one of a few
fixed actions and is never run, rendered as markup, or passed to a shell.

Nothing that changes a live system can be approved from chat. Asking for a rollback, a
scale-up or any other fix gets a link to the Mitigation tool, where the full
confirmation applies.
"""

from __future__ import annotations

import json
import os
import re
import threading
from dataclasses import dataclass
from typing import Any, Callable

import httpx

from sre_kit import incidents as actions
from sre_kit.response.engine import ResponseError, ResponseService
from sre_kit.response.providers import plain

HELP = ("/incident declare <service> <page|ticket|info> <title> · /incident ack · /incident severity <page|ticket|info>"
        " · /incident lead <@user or name> · /incident update <text> · /incident resolve <note> · /incident status."
        " In an incident channel the incident is implied; elsewhere put its id first, for example "
        "/incident ack INC-20260101-0900-checkout. Fixes to live systems are approved only in the Mitigation tool.")
LIVE = re.compile(r"\b(approve|approval|rollback|roll back|revert|execute|run|scale|restart|mitigat\w*|failover|"
                  r"fail over|deploy|sync|apply|delete|kubectl|helm|terraform)\b", re.I)
INC_ID = re.compile(r"^INC-[A-Za-z0-9-]{1,80}$")
SEVERITIES = ("page", "ticket", "info")


@dataclass
class Reply:
    text: str
    public: bool = False  # True: everyone in the channel sees it; False: only the person who typed it


class Commands:
    """Parse and run one ``/incident`` command. Used by the Socket Mode client and the tests."""

    def __init__(self, svc: ResponseService) -> None:
        self.svc = svc
        self.cfg = svc.rc.slack

    def _mitigation_link(self, incident_id: str | None) -> str:
        base = (self.svc.rc.console_url or "").rstrip("/")
        if not base:
            return "the Mitigation tool"
        return f"{base}/mitigation/" + (f"?incident={incident_id}" if incident_id else "")

    def allowed(self, user_id: str, channel_id: str) -> str | None:
        """None when allowed, otherwise the reason it isn't."""
        if user_id not in self.cfg.allowed_users:
            return "you are not in response.slack.allowed_users, so this command was not run"
        if channel_id not in self.cfg.allowed_channels and channel_id not in self.svc.rs.channel_ids("slack"):
            return "this channel is not in response.slack.allowed_channels and is not an incident channel"
        return None

    def _who(self, user_id: str, user_name: str) -> str:
        for key, p in self.svc.rc.people.items():
            if p.slack_user == user_id:
                return p.name
        return actions.actor_name(user_name, "slack user")

    def _incident(self, channel_id: str, args: list[str]) -> tuple[str, list[str]]:
        if args and INC_ID.match(args[0]):
            return args[0], args[1:]
        linked = self.svc.rs.incident_for_channel(channel_id)
        if linked:
            return linked, args
        raise ResponseError("which incident? Run this in its channel or put the id first")

    def handle(self, *, user_id: str, user_name: str, channel_id: str, text: str) -> Reply:
        refused = self.allowed(user_id, channel_id)
        if refused:
            self.svc.store.audit("response.slack", "refused", actor=actions.actor_name(user_name, "slack user"),
                                 reason=refused, user=plain(user_id, 20), channel=plain(channel_id, 20))
            return Reply(f"Not allowed: {refused}.")
        text = plain(text or "", 2000).strip()
        parts = text.split()
        verb = parts[0].lower() if parts else "help"
        args = parts[1:]
        who = self._who(user_id, user_name)
        try:
            return self._run(verb, args, text, who, channel_id)
        except ResponseError as exc:
            return Reply(f"Not done: {exc}.")
        except actions.ActionError as exc:
            return Reply(f"Not done: {exc}.")
        except KeyError:
            return Reply("Not done: no incident with that id.")

    def _run(self, verb: str, args: list[str], text: str, who: str, channel_id: str) -> Reply:
        svc = self.svc
        if verb in ("help", "?"):
            return Reply(HELP)
        if LIVE.search(verb) or (verb not in ("update", "declare", "resolve") and LIVE.search(text)):
            inc = None
            try:
                inc, _ = self._incident(channel_id, args)
            except ResponseError:
                pass
            return Reply("Changes to live systems can't be approved from chat. Open the Mitigation tool, where the "
                         f"full confirmation applies: {self._mitigation_link(inc)}")
        if verb == "declare":
            if len(args) < 3 or args[1].lower() not in SEVERITIES:
                raise ResponseError("use /incident declare <service> <page|ticket|info> <title>")
            rec = actions.create_manual(svc.store, svc.config, service=args[0], severity=args[1].lower(),
                                        title=" ".join(args[2:]), actor=who)
            return Reply(f"{who} declared {rec.id} ({rec.incident.severity.value}) on {rec.incident.service}: "
                         f"{rec.incident.summary}", public=True)
        if verb == "status":
            inc, _ = self._incident(channel_id, args)
            rec = svc.store.get_incident(inc)
            esc = svc.rs.escalation(inc) or {}
            return Reply(f"{rec.id}: {rec.status}, {rec.incident.severity.value}, lead "
                         f"{svc.lead_name(rec) or 'not assigned'}. Paging: {esc.get('note') or 'not paged'}.")
        inc, rest = self._incident(channel_id, args)
        if verb in ("ack", "acknowledge"):
            svc.acknowledge(inc, actor=who)
            return Reply(f"{who} acknowledged {inc}. Paging stopped.", public=True)
        if verb in ("severity", "sev"):
            if not rest or rest[0].lower() not in SEVERITIES:
                raise ResponseError("use /incident severity <page|ticket|info>")
            actions.set_severity(svc.store, inc, rest[0].lower(), actor=who)
            return Reply(f"{who} set {inc} to {rest[0].lower()}.", public=True)
        if verb == "lead":
            if not rest:
                raise ResponseError("use /incident lead <@user or name>")
            target = " ".join(rest)
            m = re.match(r"^<@([UW][A-Z0-9]+)(\|[^>]*)?>$", target)
            if m:
                key = next((k for k, p in svc.rc.people.items() if p.slack_user == m.group(1)), None)
                if key is None:
                    raise ResponseError("that Slack user is not in response.people")
                target = key
            svc.assign_role(inc, "lead", target, actor=who)
            return Reply(f"{who} made {svc.display(target)} the incident lead for {inc}.", public=True)
        if verb == "update":
            body = text.split(None, 1)[1] if len(text.split(None, 1)) > 1 else ""
            if body.split() and INC_ID.match(body.split()[0]):
                body = body.split(None, 1)[1] if len(body.split(None, 1)) > 1 else ""
            if not body.strip():
                raise ResponseError("write the update after /incident update")
            svc.post_update(inc, "responders", body, actor=who)
            return Reply(f"Update from {who} on {inc}: {body}", public=True)
        if verb == "resolve":
            note = " ".join(rest)
            actions.resolve(svc.store, inc, actor=who, note=note)
            return Reply(f"{who} resolved {inc}." + (f" {note}" if note else ""), public=True)
        return Reply(f"Unknown command {verb!r}. {HELP}")

    def record(self, *, user_id: str, user_name: str, channel_id: str, message_text: str) -> Reply:
        """The 'Add to incident timeline' message shortcut."""
        refused = self.allowed(user_id, channel_id)
        if refused:
            return Reply(f"Not allowed: {refused}.")
        inc = self.svc.rs.incident_for_channel(channel_id)
        if not inc:
            return Reply("Not done: this channel is not linked to an incident.")
        self.svc.record_message(inc, message_text, author=self._who(user_id, user_name), source="slack")
        return Reply(f"Added to the {inc} timeline.")


class SocketMode:
    """A Slack Socket Mode client on a background thread.

    It opens a websocket with ``apps.connections.open`` (the app-level token), acknowledges
    each envelope, and answers slash commands in the acknowledgment. If Slack is down it
    reconnects with a growing wait; the incident work never depends on it.
    """

    def __init__(self, svc: ResponseService, *, connect: Callable[[str], Any] | None = None,
                 client: httpx.Client | None = None) -> None:
        self.svc = svc
        self.commands = Commands(svc)
        self.cfg = svc.rc.slack
        self._connect = connect
        self._client = client
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.state = "stopped"
        self.last_error: str | None = None

    def ready(self) -> tuple[bool, str]:
        if not self.cfg.enabled:
            return False, "Slack is off (response.slack.enabled)"
        if not os.environ.get(self.cfg.app_token_env):
            return False, f"set {self.cfg.app_token_env} (an app-level token with connections:write)"
        if not os.environ.get(self.cfg.bot_token_env):
            return False, f"set {self.cfg.bot_token_env}"
        return True, "Socket Mode"

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="sre-kit-slack", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _open_url(self) -> str:
        token = os.environ.get(self.cfg.app_token_env, "")
        with (self._client or httpx.Client(timeout=10)) as c:
            r = c.post(f"{self.cfg.api_url.rstrip('/')}/apps.connections.open",
                       headers={"Authorization": f"Bearer {token}"})
            r.raise_for_status()
            data = r.json()
        if not data.get("ok") or not str(data.get("url", "")).startswith("wss://"):
            raise RuntimeError(f"apps.connections.open: {re.sub(r'[^a-z_]', '', str(data.get('error', 'no url')))}")
        return data["url"]

    def _ws(self, url: str) -> Any:
        if self._connect:
            return self._connect(url)
        try:
            from websockets.sync.client import connect
        except ImportError as exc:  # pragma: no cover - depends on the install
            raise RuntimeError("install the slack extra: pip install 'sre-incident-kit[slack]'") from exc
        return connect(url, open_timeout=10, max_size=1_000_000)

    def _loop(self) -> None:
        wait = 2.0
        while not self._stop.is_set():
            ok, why = self.ready()
            if not ok:
                self.state, self.last_error = "not set up", why
                return
            try:
                self.state = "connecting"
                with self._ws(self._open_url()) as ws:
                    self.state, self.last_error, wait = "connected", None, 2.0
                    self.svc.rs.health_ok("slack-socket", "connected", self.svc_now())
                    while not self._stop.is_set():
                        try:
                            raw = ws.recv(timeout=1)
                        except TimeoutError:
                            continue
                        reply = self.envelope(raw)
                        if reply is not None:
                            ws.send(json.dumps(reply))
                        if self._closing:
                            break
            except Exception as exc:  # noqa: BLE001 - chat being down never stops the incident work
                self.state, self.last_error = "reconnecting", type(exc).__name__
                self.svc.rs.health_fail("slack-socket", f"disconnected ({type(exc).__name__})", self.svc_now())
            self._stop.wait(wait)
            wait = min(wait * 2, 60)
        self.state = "stopped"

    _closing = False

    @staticmethod
    def svc_now() -> Any:
        from sre_kit.store import utcnow
        return utcnow()

    def envelope(self, raw: str | bytes) -> dict[str, Any] | None:
        """Handle one Socket Mode message; returns the acknowledgment to send (or None)."""
        self._closing = False
        try:
            msg = json.loads(raw)
        except ValueError:
            return None
        if not isinstance(msg, dict):
            return None
        kind = msg.get("type")
        if kind == "disconnect":
            self._closing = True
            return None
        env_id = msg.get("envelope_id")
        if not isinstance(env_id, str) or not env_id:
            return None
        payload = msg.get("payload") if isinstance(msg.get("payload"), dict) else {}
        reply: Reply | None = None
        if kind == "slash_commands" and payload.get("command") == "/incident":
            reply = self.commands.handle(user_id=str(payload.get("user_id", "")),
                                         user_name=str(payload.get("user_name", "")),
                                         channel_id=str(payload.get("channel_id", "")),
                                         text=str(payload.get("text", "")))
        elif kind == "interactive" and payload.get("type") == "message_action":
            msg_obj = payload.get("message") if isinstance(payload.get("message"), dict) else {}
            reply = self.commands.record(user_id=str((payload.get("user") or {}).get("id", "")),
                                         user_name=str((payload.get("user") or {}).get("username", "")),
                                         channel_id=str((payload.get("channel") or {}).get("id", "")),
                                         message_text=str(msg_obj.get("text", "")))
            ch = str((payload.get("channel") or {}).get("id", ""))
            uid = str((payload.get("user") or {}).get("id", ""))
            if reply and ch and uid:
                try:
                    self.svc.providers.slack.ephemeral(ch, uid, reply.text)
                except Exception:  # noqa: BLE001
                    pass
            return {"envelope_id": env_id}
        out: dict[str, Any] = {"envelope_id": env_id}
        if reply is not None:
            from sre_kit.response.providers import slack_escape
            out["payload"] = {"response_type": "in_channel" if reply.public else "ephemeral",
                              "text": slack_escape(reply.text)}
        return out

