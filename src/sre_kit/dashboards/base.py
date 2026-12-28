"""The shared dashboard shell: one FastAPI app per tool, the same layout and security for all.

A tool app runs either **alone** (``sre-kit ui <tool>``, its own process and port, with its
own guard and login) or **mounted in the Incident Console** under ``/<tool>`` (see
:mod:`sre_kit.dashboards.console`), where the console's single guard, session and login
cover every tool. The same pages, scripts and API work in both: every address in a page is
written relative to ``{{ROOT}}``, the place the app is mounted.

Pages are plain files in ``sre_kit/web/<tool>/``. The only server-side substitution is
fixed text (the CSRF token, the mode, the mount root, the tool's name and the DEMO banner):
external text is always sent as JSON and the page inserts it with ``textContent``.

A tool module provides ``routes(ctx)``, ``coverage(ctx)``, ``overview(ctx)`` and
``progress(ctx, incident_id)``, and optionally ``start(ctx)`` / ``stop(ctx)``.
"""

from __future__ import annotations

import logging
import re
import threading
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import parse_qs, urlencode

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from sre_kit.dashboards.security import Guard, SecurityMiddleware, host_name
from sre_kit.dashboards.tools import BY_KEY, TOOLS, ToolSpec, is_built
from sre_kit.runtime import Runtime

log = logging.getLogger("sre_kit.dashboards")

WEB = Path(__file__).resolve().parent.parent / "web"
DEMO_BANNER = ('<div class="demo-banner" role="note"><strong>DEMO</strong> Practice data in its own database. '
               'Nothing here can execute a change or contact anyone.</div>')
SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$")
NOT_BUILT = {"state": "not_built", "state_text": "Not built yet", "attention": 0,
             "needs": "This tool is not built yet.", "next_action": None}


@dataclass
class ToolContext:
    """What a tool's routes need: its spec, the runtime, the guard and a lock for shared state."""

    spec: ToolSpec
    rt: Runtime
    guard: Guard
    #: where the app is mounted: "" alone, "/detection" inside the console
    root: str = ""
    lock: threading.RLock = field(default_factory=threading.RLock)
    #: started on app startup, stopped on shutdown
    background: list[Any] = field(default_factory=list)

    @property
    def demo(self) -> bool:
        return self.rt.demo

    @property
    def console(self) -> bool:
        return bool(self.root)


def check_id(value: str) -> str:
    """Reject ids that could not have come from the store (path tricks, markup)."""
    if not SAFE_ID.match(value):
        raise HTTPException(400, "invalid id")
    return value


def tool_url(ctx: ToolContext, request: Request, key: str, **params: str) -> str:
    """Address of another tool: inside the console when it runs, else its own port on this host name."""
    query = urlencode({k: v for k, v in params.items() if v})
    suffix = f"?{query}" if query else ""
    if ctx.console:
        return f"/{key}/{suffix}"
    name = host_name(request.headers.get("host", "127.0.0.1"))
    name = f"[{name}]" if ":" in name else name
    return f"{request.url.scheme}://{name}:{BY_KEY[key].port}/{suffix}"


def menu_entries(current: str | None, url_for: Any, overviews: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """The menu: the six numbered steps in order, then Response. Unbuilt tools can't be opened."""
    out = []
    for t in TOOLS:
        built = is_built(t.key)
        ov = overviews.get(t.key) or {}
        out.append({"key": t.key, "number": t.number, "name": t.name, "label": t.label, "built": built,
                    "url": url_for(t.key) if built else None, "current": t.key == current,
                    "attention": ov.get("attention"), "error": ov.get("error"),
                    "state": ov.get("state") if built else "not_built"})
    return out


def safe_overview(module: ModuleType, ctx: ToolContext) -> dict[str, Any]:
    """A tool's overview card; a failing tool yields an error card instead of breaking the caller."""
    try:
        return module.overview(ctx)
    except Exception as exc:  # noqa: BLE001 - one tool failing must not affect the others
        log.exception("overview of %s failed", ctx.spec.key)
        return {"state": "unknown", "state_text": "Error", "attention": None, "error": f"{type(exc).__name__}",
                "needs": "This tool could not report its state. Open it to see the error.", "next_action": None}


def render(guard: Guard, rt: Runtime, request: Request, path: Path, values: dict[str, str]) -> HTMLResponse:
    """A page file with fixed values filled in, plus the session cookie on first visit."""
    html = path.read_text(encoding="utf-8")
    sid = request.cookies.get(guard.cookie)
    new = sid is None
    sid = sid or guard.new_sid()
    fixed = {"CSRF": guard.csrf_for(sid), "MODE": "demo" if rt.demo else "live",
             "DEMO_BANNER": DEMO_BANNER if rt.demo else "", **values}
    for key, value in fixed.items():
        html = html.replace("{{" + key + "}}", value)
    resp = HTMLResponse(html)
    if new:
        resp.set_cookie(guard.cookie, sid, httponly=True, samesite="strict", path="/",
                        secure=request.url.scheme == "https")
    return resp


def add_auth_routes(app: FastAPI, guard: Guard, rt: Runtime, *, title: str, key: str) -> None:
    """Login and logout at the root of a standalone tool or of the console."""

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request) -> Response:
        if not guard.login_required:
            return RedirectResponse("/", status_code=303)
        return render(guard, rt, request, WEB / "shared" / "login.html", {"TITLE": title, "ROOT": ""})

    @app.post("/login")
    async def login(request: Request) -> Response:
        form = parse_qs((await request.body()).decode("utf-8", "replace"), max_num_fields=10)
        token, csrf, nxt = (form.get(k, [""])[0][:512] for k in ("token", "csrf", "next"))
        sid = request.cookies.get(guard.cookie)
        if not guard.login_required:
            return RedirectResponse("/", status_code=303)
        if not guard.csrf_ok(sid, csrf):
            return RedirectResponse("/login?error=expired", status_code=303)
        if guard.throttled() or not guard.login(sid or "", token):
            rt.store.audit("dashboard_login", "refused", actor=None, tool=key)
            return RedirectResponse("/login?error=" + ("wait" if guard.throttled() else "token"), status_code=303)
        rt.store.audit("dashboard_login", "ok", actor=None, tool=key)
        target = nxt if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt else "/"
        return RedirectResponse(target, status_code=303)

    @app.post("/logout")
    def logout(request: Request) -> Response:
        guard.logout(request.cookies.get(guard.cookie))
        return JSONResponse({"ok": True})


def create_app(spec: ToolSpec, rt: Runtime, guard: Guard, module: ModuleType, *, root: str = "") -> FastAPI:
    """One tool's app. ``root`` is set when the console mounts it; the console then owns
    security, login and the start/stop of background work."""
    ctx = ToolContext(spec, rt, guard, root=root)
    mounted = bool(root)

    @asynccontextmanager
    async def lifespan(_: FastAPI):  # noqa: ANN202
        start_tool(app)
        try:
            yield
        finally:
            stop_tool(app)

    app = FastAPI(title=f"sre-kit {spec.name}", docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=None if mounted else lifespan)
    app.state.ctx, app.state.module = ctx, module
    app.mount("/static/shared", StaticFiles(directory=WEB / "shared"), name="shared")
    app.mount(f"/static/{spec.key}", StaticFiles(directory=WEB / spec.key), name=spec.key)

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        title = f"{spec.label} · Incident Console" if mounted else spec.label
        return render(guard, rt, request, WEB / spec.key / "index.html",
                      {"ROOT": root, "TITLE": title, "HEADING": spec.label, "QUESTION": spec.question,
                       "SHELL": "console" if mounted else "standalone"})

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "tool": spec.key, "mode": "demo" if ctx.demo else "live"}

    if not mounted:
        add_auth_routes(app, guard, rt, title=spec.label, key=spec.key)

    @app.get("/api/session")
    def session(request: Request) -> dict[str, Any]:
        """Who this tool is and, when it runs alone, its menu (the console serves its own)."""
        nxt = BY_KEY[spec.next] if spec.next else None
        menu = None if mounted else menu_entries(spec.key, lambda k: tool_url(ctx, request, k),
                                                 {spec.key: safe_overview(module, ctx)})
        return {"tool": {"key": spec.key, "name": spec.name, "label": spec.label, "question": spec.question,
                         "port": spec.port},
                "mode": "demo" if ctx.demo else "live", "shell": "console" if mounted else "standalone",
                "menu": menu, "login_required": guard.login_required,
                "next": {"key": nxt.key, "label": nxt.label, "built": is_built(nxt.key)} if nxt else None}

    @app.get("/api/coverage")
    def coverage_list() -> dict[str, Any]:
        return {"items": module.coverage(ctx)}

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        return module.overview(ctx)

    @app.exception_handler(KeyError)
    async def not_found(_: Request, exc: KeyError) -> JSONResponse:
        return JSONResponse({"detail": "not found"}, status_code=404)

    app.include_router(module.routes(ctx))
    if not mounted:
        app.add_middleware(SecurityMiddleware, guard=guard)
    return app


def start_tool(app: FastAPI) -> None:
    start = getattr(app.state.module, "start", None)
    if start:
        start(app.state.ctx)


def stop_tool(app: FastAPI) -> None:
    stop = getattr(app.state.module, "stop", None)
    if stop:
        stop(app.state.ctx)


def make_guard(spec: ToolSpec, rt: Runtime, host: str) -> Guard:
    """The guard for a tool or the console, from the server config (tokens from the environment only)."""
    server = rt.config.server
    return Guard(tool=spec.key, bind_host=host, allowed_hosts=server.allowed_hosts, token=server.dashboard_token(),
                 max_body_bytes=server.max_body_bytes, webhook_token=server.webhook_token())
