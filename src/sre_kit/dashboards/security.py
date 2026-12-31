"""Protection shared by every dashboard.

- **Host check**: only localhost names, the bound address and ``server.allowed_hosts``
  (stops DNS-rebinding pages from talking to a local dashboard).
- **Origin + CSRF**: every state-changing request needs a matching ``Origin`` and an
  ``X-CSRF-Token`` derived from the browser's session cookie (scripts may instead send
  ``Authorization: Bearer <dashboard token>``, which browsers never add cross-site).
- **Login**: when a dashboard token is set (required beyond localhost), every page and
  API call needs a session from ``/login`` or the bearer token. The token is separate
  from the webhook token and is never stored or logged.
- **Size limit**: request bodies over ``server.max_body_bytes`` get 413.
- **Headers**: a strict Content-Security-Policy with no inline scripts, nosniff, no
  framing, no referrer to other sites, no caching.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import quote, urlsplit

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
       "font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
SECURITY_HEADERS = [
    (b"content-security-policy", CSP.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"same-origin"),   # no-referrer makes browsers send "Origin: null" on POSTs
    (b"cache-control", b"no-store"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
]
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}
LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}
SESSION_SECONDS = 12 * 3600
#: paths reachable without a session (the login page needs its styles)
PUBLIC = ("/login", "/healthz", "/static/shared/")

Scope = dict[str, Any]
ASGIApp = Callable[[Scope, Callable[[], Awaitable[dict]], Callable[[dict], Awaitable[None]]], Awaitable[None]]


def host_name(host_header: str) -> str:
    """The hostname part of a Host header, lowercased ("[::1]:8001" -> "::1")."""
    host = host_header.strip().lower()
    if host.startswith("["):
        return host[1:host.find("]")] if "]" in host else host
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


_HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


def allowed_host(value: str) -> str:
    """One exact host name (or address) a dashboard may answer to; never a wildcard.

    A URL is accepted and reduced to its host name (``https://x-8000.example.com/`` ->
    ``x-8000.example.com``). Raises ValueError for ``*``, patterns, empty values and
    the any-address names (``0.0.0.0``, ``::``).
    """
    import ipaddress

    raw = (value or "").strip().lower()
    host = (urlsplit(raw).hostname or "") if "://" in raw else raw
    if not host or any(ch in host for ch in "*?[]/ ,"):
        raise ValueError(f"{value!r} is not one exact host name (wildcards and patterns are never accepted)")
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        if ip.is_unspecified:
            raise ValueError(f"{value!r} would accept every address")
        return str(ip)
    if not _HOSTNAME.match(host):
        raise ValueError(f"{value!r} is not a valid host name")
    return host


class Guard:
    """Per-process security state for one dashboard."""

    def __init__(self, *, tool: str, bind_host: str, allowed_hosts: list[str], token: str | None,
                 max_body_bytes: int, webhook_token: str | None = None) -> None:
        if token and webhook_token and hmac.compare_digest(token, webhook_token):
            raise ValueError("the dashboard token must differ from the webhook token")
        self.tool = tool
        self.token = token
        self.max_body = max_body_bytes
        #: hosts a person named (server.allowed_hosts or `ui --allow-host`): exact names only
        self.named = {allowed_host(h) for h in allowed_hosts}
        self.allowed = set(LOOPBACK_NAMES) | self.named
        if bind_host not in ("0.0.0.0", "::", ""):
            self.allowed.add(host_name(bind_host))
        self.cookie = f"srekit_{tool}_sid"
        self._secret = secrets.token_bytes(32)
        self._sessions: dict[str, float] = {}
        self._failures: deque[float] = deque(maxlen=20)

    # -- sessions / CSRF --------------------------------------------------------------

    @property
    def login_required(self) -> bool:
        return bool(self.token)

    def new_sid(self) -> str:
        return secrets.token_urlsafe(32)

    def csrf_for(self, sid: str) -> str:
        return hmac.new(self._secret, sid.encode(), hashlib.sha256).hexdigest()

    def csrf_ok(self, sid: str | None, token: str | None) -> bool:
        return bool(sid and token) and hmac.compare_digest(self.csrf_for(sid), token)  # type: ignore[arg-type]

    def authenticated(self, sid: str | None, authorization: str | None) -> bool:
        if not self.login_required:
            return True
        if authorization and self.bearer_ok(authorization):
            return True
        expiry = self._sessions.get(sid or "")
        return bool(expiry and expiry > time.time())

    def bearer_ok(self, authorization: str) -> bool:
        return bool(self.token) and hmac.compare_digest(authorization.encode(), f"Bearer {self.token}".encode())

    def throttled(self) -> bool:
        """True after 5 failed logins within a minute."""
        now = time.time()
        return sum(1 for t in self._failures if now - t < 60) >= 5

    def login(self, sid: str, token: str) -> bool:
        if self.throttled():
            return False
        if self.token and hmac.compare_digest(token.encode(), self.token.encode()):
            self._sessions[sid] = time.time() + SESSION_SECONDS
            return True
        self._failures.append(time.time())
        return False

    def logout(self, sid: str | None) -> None:
        self._sessions.pop(sid or "", None)


def _headers(scope: Scope) -> dict[str, str]:
    return {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}


def _cookie(headers: dict[str, str], name: str) -> str | None:
    for part in headers.get("cookie", "").split(";"):
        key, _, value = part.strip().partition("=")
        if key == name:
            return value
    return None


class SecurityMiddleware:
    """ASGI middleware applying :class:`Guard` to every request."""

    def __init__(self, app: ASGIApp, guard: Guard) -> None:
        self.app, self.guard = app, guard

    async def __call__(self, scope: Scope, receive: Callable, send: Callable) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        g = self.guard
        headers = _headers(scope)
        method, path = scope["method"], scope["path"]

        async def secure_send(message: dict) -> None:
            if message["type"] == "http.response.start":
                message.setdefault("headers", [])
                message["headers"] = [h for h in message["headers"] if h[0].lower() != b"cache-control"]
                message["headers"].extend(SECURITY_HEADERS)
            await send(message)

        async def reject(status: int, text: str, extra: list[tuple[bytes, bytes]] | None = None) -> None:
            body = text.encode()
            await secure_send({"type": "http.response.start", "status": status,
                               "headers": [(b"content-type", b"text/plain; charset=utf-8"),
                                           (b"content-length", str(len(body)).encode()), *(extra or [])]})
            await send({"type": "http.response.body", "body": body})

        if host_name(headers.get("host", "")) not in g.allowed:
            await reject(421, "This dashboard does not answer to that host name. Add it to server.allowed_hosts.")
            return
        sid = _cookie(headers, g.cookie)
        bearer = headers.get("authorization")
        bearer_valid = bool(bearer) and g.bearer_ok(bearer or "")

        if method in UNSAFE:
            try:
                length = int(headers.get("content-length", "0") or 0)
            except ValueError:
                length = g.max_body + 1
            if length > g.max_body:
                await reject(413, "Request too large.")
                return
            if not bearer_valid:
                origin = headers.get("origin")
                same = bool(origin) and urlsplit(origin or "").netloc.lower() == headers.get("host", "").lower()
                # behind a proxy that rewrites Host (Killercoda's port addresses), the page's
                # own named host is the Origin; it must be one a person named exactly
                named = bool(origin) and (urlsplit(origin or "").hostname or "") in g.named
                if not (same or named):
                    await reject(403, "Cross-site request refused (Origin does not match).")
                    return
                if path != "/login" and not g.csrf_ok(sid, headers.get("x-csrf-token")):
                    await reject(403, "Missing or stale CSRF token. Reload the page.")
                    return
            # read the body with a hard limit (chunked requests carry no length)
            chunks, size = [], 0
            more = True
            while more:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                size += len(chunk)
                if size > g.max_body:
                    await reject(413, "Request too large.")
                    return
                chunks.append(chunk)
                more = message.get("more_body", False)
            body = b"".join(chunks)
            sent = False

            async def replay() -> dict:
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()

            receive = replay

        public = any(path == p or (p.endswith("/") and path.startswith(p)) for p in PUBLIC)
        if not public and not g.authenticated(sid, bearer):
            if "/api/" in path or method in UNSAFE:
                await reject(401, "Log in first.")
            else:
                target = quote(scope.get("path", "/") + ("?" + scope["query_string"].decode("latin-1")
                                                         if scope.get("query_string") else ""), safe="")
                await secure_send({"type": "http.response.start", "status": 303,
                                   "headers": [(b"location", f"/login?next={target}".encode()),
                                               (b"content-length", b"0")]})
                await send({"type": "http.response.body", "body": b""})
            return
        await self.app(scope, receive, secure_send)
