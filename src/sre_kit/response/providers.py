"""Page and message providers behind one interface.

Paging: ntfy (push), email (SMTP), Twilio (SMS and voice), or a hand-off to PagerDuty.
Chat: Slack Web API and Teams incoming webhooks. Plus the heartbeat to an outside monitor.

Every send returns what is actually known: **Sent** (the provider accepted it),
**Delivered** (the provider says it reached the phone, or the call was answered),
**Failed**, or **Unknown**. None of these means a person saw it: only an
acknowledgment stops an escalation.

Secrets (tokens, passwords, webhook and heartbeat URLs) are read from the environment
at send time. Errors are reported by type and status code only, never with the URL or
response body, so a secret in a URL can't leak into the database or the page.
In demo mode every provider is replaced by ``Simulated``: nothing leaves the machine.
"""

from __future__ import annotations

import os
import re
import smtplib
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any, Callable
from xml.sax.saxutils import escape as xml_escape

import httpx

from sre_kit.config import Config, PersonConfig, ResponseConfig

SENT, DELIVERED, FAILED, UNKNOWN = "sent", "delivered", "failed", "unknown"
STATUS_TEXT = {SENT: "Sent", DELIVERED: "Delivered", FAILED: "Failed", UNKNOWN: "Unknown", "sending": "Unknown"}
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def plain(text: str, limit: int = 1000) -> str:
    """Untrusted text made safe to put in a page or message: no control characters, bounded length."""
    return _CTRL.sub(" ", text or "")[:limit]


@dataclass
class Page:
    """One message to one person (or a chat channel) on one channel."""

    channel: str
    to: str
    title: str
    body: str
    incident_id: str | None = None
    url: str | None = None
    test: bool = False


@dataclass
class Result:
    status: str
    detail: str
    ref: str | None = None
    simulated: bool = False


class ProviderError(RuntimeError):
    """A provider is not set up (its message says what is missing)."""


def _err(exc: Exception) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code}"
    return type(exc).__name__


class Provider:
    name = "provider"
    channels: tuple[str, ...] = ()
    simulated = False

    def ready(self) -> tuple[bool, str]:
        """Is it set up? (never contacts the provider)"""
        raise NotImplementedError

    def send(self, page: Page) -> Result:
        raise NotImplementedError

    def refresh(self, ref: str, channel: str) -> Result | None:
        """Ask the provider what happened to an earlier send (None: it can't tell us more)."""
        return None


class Ntfy(Provider):
    """ntfy (self-hosted or ntfy.sh): JSON publish to the person's topic. ntfy says it was accepted, not seen."""

    name, channels = "ntfy", ("ntfy",)

    def __init__(self, cfg: ResponseConfig, client: httpx.Client | None = None) -> None:
        self.ep = cfg.ntfy
        self.client = client

    def ready(self) -> tuple[bool, str]:
        return (True, f"server {self.ep.url}") if self.ep.url else (False, "set response.ntfy.url")

    def send(self, page: Page) -> Result:
        if not self.ep.url:
            raise ProviderError("ntfy is not set up (response.ntfy.url)")
        headers = {"Authorization": f"Bearer {self.ep.token()}"} if self.ep.token() else {}
        body: dict[str, Any] = {"topic": page.to, "title": plain(page.title, 200), "message": plain(page.body, 3000),
                                "priority": 3 if page.test else 5, "tags": ["test_tube" if page.test else "rotating_light"]}
        if page.url:
            body["click"] = page.url
        with _client(self.client, self.ep.timeout_seconds) as c:
            r = c.post(self.ep.url.rstrip("/"), json=body, headers=headers)
            r.raise_for_status()
            ref = str(r.json().get("id", "")) if "json" in r.headers.get("content-type", "") else None
        return Result(SENT, "accepted by ntfy (it can't tell whether the phone showed it)", ref)


class Email(Provider):
    name, channels = "email", ("email",)

    def __init__(self, cfg: ResponseConfig, smtp_factory: Callable[..., Any] | None = None) -> None:
        self.cfg = cfg.email
        self.smtp_factory = smtp_factory or smtplib.SMTP

    def ready(self) -> tuple[bool, str]:
        if not (self.cfg.host and self.cfg.sender):
            return False, "set response.email.host and response.email.sender"
        return True, f"SMTP {self.cfg.host}:{self.cfg.port}"

    def send(self, page: Page) -> Result:
        ok, why = self.ready()
        if not ok:
            raise ProviderError(f"email is not set up ({why})")
        msg = EmailMessage()
        msg["From"], msg["To"] = self.cfg.sender, page.to
        msg["Subject"] = plain(page.title, 200).replace("\n", " ")
        msg.set_content(plain(page.body, 10000) + (f"\n\n{page.url}" if page.url else ""))
        password = os.environ.get(self.cfg.password_env) if self.cfg.password_env else None
        with self.smtp_factory(self.cfg.host, self.cfg.port, timeout=self.cfg.timeout_seconds) as s:
            if self.cfg.starttls:
                s.starttls()
            if self.cfg.username and password:
                s.login(self.cfg.username, password)
            refused = s.send_message(msg)
        if refused:
            return Result(FAILED, "the mail server refused the address")
        return Result(SENT, "accepted by the mail server (email can't confirm it was read)")


_TWILIO_SMS = {"delivered": DELIVERED, "read": DELIVERED, "failed": FAILED, "undelivered": FAILED,
               "canceled": FAILED}
_TWILIO_CALL = {"completed": DELIVERED, "busy": FAILED, "no-answer": FAILED, "failed": FAILED, "canceled": FAILED}


class Twilio(Provider):
    """SMS and voice through Twilio. Delivery is checked afterwards: SMS 'delivered', or the call 'completed'
    (answered by someone or by voicemail: still not an acknowledgment)."""

    name, channels = "twilio", ("sms", "voice")

    def __init__(self, cfg: ResponseConfig, client: httpx.Client | None = None) -> None:
        self.cfg = cfg.twilio
        self.client = client

    def ready(self) -> tuple[bool, str]:
        if not (self.cfg.account_sid and self.cfg.from_number):
            return False, "set response.twilio.account_sid and from_number"
        if not os.environ.get(self.cfg.auth_token_env):
            return False, f"set {self.cfg.auth_token_env} in the environment"
        return True, f"Twilio from {mask(self.cfg.from_number)}"

    def _auth(self) -> tuple[str, str]:
        return self.cfg.account_sid or "", os.environ.get(self.cfg.auth_token_env) or ""

    def _base(self) -> str:
        return f"{self.cfg.api_url.rstrip('/')}/2010-04-01/Accounts/{self.cfg.account_sid}"

    def send(self, page: Page) -> Result:
        ok, why = self.ready()
        if not ok:
            raise ProviderError(f"Twilio is not set up ({why})")
        text = plain(f"{page.title}. {page.body}", 1200)
        with _client(self.client, self.cfg.timeout_seconds) as c:
            if page.channel == "sms":
                data = {"To": page.to, "From": self.cfg.from_number, "Body": text + (f" {page.url}" if page.url else "")}
                r = c.post(f"{self._base()}/Messages.json", data=data, auth=self._auth())
            else:
                twiml = f"<Response><Say>{xml_escape(text)}</Say><Pause length=\"1\"/><Say>{xml_escape(text)}</Say></Response>"
                r = c.post(f"{self._base()}/Calls.json", data={"To": page.to, "From": self.cfg.from_number,
                                                               "Twiml": twiml}, auth=self._auth())
            r.raise_for_status()
            sid = str(r.json().get("sid") or "")
        if not re.match(r"^(SM|MM|CA)[0-9a-f]{32}$", sid):
            return Result(UNKNOWN, "Twilio accepted the request but returned no message id")
        return Result(SENT, "accepted by Twilio; delivery is checked next", sid)

    def refresh(self, ref: str, channel: str) -> Result | None:
        if not re.match(r"^(SM|MM|CA)[0-9a-f]{32}$", ref or ""):
            return None
        kind = "Messages" if channel == "sms" else "Calls"
        with _client(self.client, self.cfg.timeout_seconds) as c:
            r = c.get(f"{self._base()}/{kind}/{ref}.json", auth=self._auth())
            r.raise_for_status()
            st = str(r.json().get("status") or "")
        table = _TWILIO_SMS if channel == "sms" else _TWILIO_CALL
        if st in table:
            what = {"completed": "the call was answered (maybe by voicemail)", "delivered": "the phone received it"}
            return Result(table[st], what.get(st, f"Twilio says {st}"), ref)
        return None


class PagerDuty(Provider):
    """Hand-off to PagerDuty (Events API v2): PagerDuty then runs its own escalation."""

    name, channels = "pagerduty", ("pagerduty",)

    def __init__(self, cfg: ResponseConfig, client: httpx.Client | None = None) -> None:
        self.cfg = cfg.pagerduty
        self.client = client

    def ready(self) -> tuple[bool, str]:
        if not os.environ.get(self.cfg.routing_key_env):
            return False, f"set {self.cfg.routing_key_env} in the environment"
        return True, "PagerDuty Events API v2"

    def event(self, action: str, dedup_key: str, summary: str = "", severity: str = "critical",
              source: str = "sre-kit") -> Result:
        key = os.environ.get(self.cfg.routing_key_env)
        if not key:
            raise ProviderError(f"PagerDuty is not set up ({self.cfg.routing_key_env})")
        body: dict[str, Any] = {"routing_key": key, "event_action": action, "dedup_key": dedup_key}
        if action == "trigger":
            body["payload"] = {"summary": plain(summary, 1000), "source": plain(source, 200), "severity": severity}
        with _client(self.client, self.cfg.timeout_seconds) as c:
            r = c.post(f"{self.cfg.api_url.rstrip('/')}/v2/enqueue", json=body)
            r.raise_for_status()
        return Result(SENT, f"PagerDuty accepted the {action} event", dedup_key)

    def send(self, page: Page) -> Result:
        return self.event("trigger", page.incident_id or f"test-{os.getpid()}", f"{page.title}: {page.body}",
                          severity="info" if page.test else "critical")


class Simulated(Provider):
    """Demo mode: records what would have been sent. Nothing leaves the machine."""

    simulated = True

    def __init__(self, name: str, channels: tuple[str, ...]) -> None:
        self.name, self.channels = name, channels
        self.sent: list[Page] = []

    def ready(self) -> tuple[bool, str]:
        return True, "simulated (demo mode)"

    def send(self, page: Page) -> Result:
        self.sent.append(page)
        return Result(SENT, "simulated: demo mode sends nothing", simulated=True)

    def event(self, action: str, dedup_key: str, summary: str = "", **_: Any) -> Result:
        return Result(SENT, f"simulated PagerDuty {action}: demo mode sends nothing", dedup_key, simulated=True)


# --- chat -----------------------------------------------------------------------------------------

class ChatError(RuntimeError):
    """The chat service refused or could not be reached (message has no secrets)."""


class Slack:
    """The Slack Web API calls the kit makes (the scopes they need are listed in the README)."""

    name = "slack"
    simulated = False

    def __init__(self, cfg: ResponseConfig, client: httpx.Client | None = None) -> None:
        self.cfg = cfg.slack
        self.client = client

    def ready(self) -> tuple[bool, str]:
        if not self.cfg.enabled:
            return False, "set response.slack.enabled: true"
        if not os.environ.get(self.cfg.bot_token_env):
            return False, f"set {self.cfg.bot_token_env} in the environment"
        return True, "Slack Web API"

    def call(self, method: str, body: dict[str, Any]) -> dict[str, Any]:
        token = os.environ.get(self.cfg.bot_token_env)
        if not self.cfg.enabled or not token:
            raise ChatError("Slack is not set up")
        try:
            with _client(self.client, self.cfg.timeout_seconds) as c:
                r = c.post(f"{self.cfg.api_url.rstrip('/')}/{method}", json=body,
                           headers={"Authorization": f"Bearer {token}"})
                r.raise_for_status()
                data = r.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise ChatError(f"Slack {method}: {_err(exc)}") from None
        if not isinstance(data, dict) or not data.get("ok"):
            code = str(data.get("error", "unknown error")) if isinstance(data, dict) else "bad reply"
            raise ChatError(f"Slack {method}: {re.sub(r'[^a-z_]', '', code)[:60]}")
        return data

    def post(self, channel: str, text: str) -> str:
        data = self.call("chat.postMessage", {"channel": channel, "text": slack_escape(text), "unfurl_links": False,
                                              "unfurl_media": False})
        return str(data.get("ts", ""))

    def ephemeral(self, channel: str, user: str, text: str) -> None:
        self.call("chat.postEphemeral", {"channel": channel, "user": user, "text": slack_escape(text)})

    def create_channel(self, name: str) -> tuple[str, str]:
        data = self.call("conversations.create", {"name": name, "is_private": False})
        ch = data.get("channel") or {}
        return str(ch.get("id", "")), str(ch.get("name", name))

    def channel_info(self, channel_id: str) -> str:
        data = self.call("conversations.info", {"channel": channel_id})
        return str((data.get("channel") or {}).get("name", ""))

    def invite(self, channel_id: str, users: list[str]) -> None:
        if users:
            self.call("conversations.invite", {"channel": channel_id, "users": ",".join(users)})


class Teams:
    """Outgoing notifications only, through a Teams incoming webhook (or a Workflows webhook)."""

    name = "teams"
    simulated = False

    def __init__(self, cfg: ResponseConfig, client: httpx.Client | None = None) -> None:
        self.cfg = cfg.teams
        self.client = client

    def ready(self) -> tuple[bool, str]:
        if not self.cfg.enabled:
            return False, "set response.teams.enabled: true"
        if not os.environ.get(self.cfg.webhook_url_env):
            return False, f"set {self.cfg.webhook_url_env} in the environment"
        return True, "Teams incoming webhook"

    def post(self, channel: str | None, text: str) -> str:
        url = os.environ.get(self.cfg.webhook_url_env)
        if not self.cfg.enabled or not url:
            raise ChatError("Teams is not set up")
        card = {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                        "version": "1.4", "body": [{"type": "TextBlock", "text": plain(text, 4000), "wrap": True}]}}]}
        try:
            with _client(self.client, self.cfg.timeout_seconds) as c:
                r = c.post(url, json=card)
                r.raise_for_status()
        except httpx.HTTPError as exc:
            raise ChatError(f"Teams webhook: {_err(exc)}") from None
        return ""


class SimulatedChat:
    """Demo mode chat: channel ids are made up and nothing is posted."""

    simulated = True

    def __init__(self, name: str) -> None:
        self.name = name
        self.posted: list[tuple[str | None, str]] = []
        self._n = 0

    def ready(self) -> tuple[bool, str]:
        return True, "simulated (demo mode)"

    def post(self, channel: str | None, text: str) -> str:
        self.posted.append((channel, text))
        return "simulated"

    def ephemeral(self, channel: str, user: str, text: str) -> None:
        self.posted.append((channel, text))

    def create_channel(self, name: str) -> tuple[str, str]:
        self._n += 1
        return f"CDEMO{self._n:04d}", name

    def channel_info(self, channel_id: str) -> str:
        return "demo-channel"

    def invite(self, channel_id: str, users: list[str]) -> None:
        return None


def slack_escape(text: str) -> str:
    """Slack treats < > & as markup (mentions like <!channel>); escape them so untrusted text stays text."""
    return plain(text, 3500).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class Heartbeat:
    """Ping an outside monitor. If the pings stop, that monitor (not this tool) alerts you."""

    name = "heartbeat"

    def __init__(self, cfg: ResponseConfig, client: httpx.Client | None = None, *, simulated: bool = False) -> None:
        self.cfg = cfg.heartbeat
        self.client = client
        self.simulated = simulated

    def ready(self) -> tuple[bool, str]:
        if self.simulated:
            return True, "simulated (demo mode)"
        if not os.environ.get(self.cfg.url_env):
            return False, f"no heartbeat: set {self.cfg.url_env} to your monitor's ping URL"
        return True, "pinging the URL in " + self.cfg.url_env

    def ping(self) -> Result:
        if self.simulated:
            return Result(SENT, "simulated heartbeat (demo mode)", simulated=True)
        url = os.environ.get(self.cfg.url_env)
        if not url:
            raise ProviderError("no heartbeat URL")
        with _client(self.client, self.cfg.timeout_seconds) as c:
            r = c.get(url)
            r.raise_for_status()
        return Result(SENT, f"monitor answered HTTP {r.status_code}")


class _Borrowed:
    """Use a caller's client without closing it."""

    def __init__(self, client: httpx.Client) -> None:
        self.client = client

    def __enter__(self) -> httpx.Client:
        return self.client

    def __exit__(self, *exc: object) -> None:
        return None


def _client(client: httpx.Client | None, timeout: float) -> Any:
    return _Borrowed(client) if client is not None else httpx.Client(timeout=timeout, follow_redirects=False)


def mask(value: str | None) -> str | None:
    """Show enough of a phone number or address to recognize it, not to copy it."""
    if not value:
        return None
    if "@" in value:
        user, _, domain = value.partition("@")
        return f"{user[:1]}…@{domain}"
    return f"…{value[-4:]}" if len(value) > 4 else "…"


def address(person: PersonConfig, channel: str) -> str | None:
    return {"ntfy": person.ntfy_topic, "email": person.email, "sms": person.phone, "voice": person.phone}.get(channel)


@dataclass
class Providers:
    """Everything that sends, built once per process from the config (or simulated in demo mode)."""

    paging: dict[str, Provider]
    pagerduty: Any
    slack: Any
    teams: Any
    heartbeat: Heartbeat

    @classmethod
    def build(cls, config: Config, *, demo: bool) -> Providers:
        rc = config.response
        if demo:
            return cls({"ntfy": Simulated("ntfy", ("ntfy",)), "email": Simulated("email", ("email",)),
                        "sms": Simulated("twilio", ("sms", "voice")), "voice": Simulated("twilio", ("sms", "voice"))},
                       Simulated("pagerduty", ("pagerduty",)), SimulatedChat("slack"), SimulatedChat("teams"),
                       Heartbeat(rc, simulated=True))
        tw = Twilio(rc)
        return cls({"ntfy": Ntfy(rc), "email": Email(rc), "sms": tw, "voice": tw}, PagerDuty(rc), Slack(rc), Teams(rc),
                   Heartbeat(rc))
