"""The Incident Console: every tool under one address, one menu, one sign-in and one database.

``sre-kit ui`` serves this on port 8000. Each built tool's own app (the same app that
``sre-kit ui <tool>`` runs alone) is mounted under ``/<tool>``. The console adds:

* ``/``: the overview, six numbered cards in order plus Response, with open incidents;
* ``/api/menu``: the menu, with a count beside each tool that needs attention;
* ``/api/progress/<incident>``: where one incident stands in each step.

One guard (session, CSRF and access token) protects everything. Each tool's background
work starts once, here. A tool that fails at startup or while answering only affects its
own page and card: the menu, the overview and the other tools keep working.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from sre_kit import incidents as actions
from sre_kit.dashboards.base import (
    NOT_BUILT,
    WEB,
    add_auth_routes,
    check_id,
    create_app,
    make_guard,
    menu_entries,
    render,
    safe_overview,
    start_tool,
    stop_tool,
)
from sre_kit.dashboards.security import SecurityMiddleware
from sre_kit.dashboards.tools import BY_KEY, CONSOLE, TOOLS
from sre_kit.runtime import Runtime

log = logging.getLogger("sre_kit.dashboards.console")


class _ToolMount:
    """Serves one tool's app, or its own error once it has failed, so nothing else is affected."""

    def __init__(self, key: str, sub: FastAPI, failed: dict[str, str]) -> None:
        self.key, self.sub, self.failed = key, sub, failed

    async def __call__(self, scope, receive, send) -> None:  # noqa: ANN001
        if scope["type"] != "http" or self.key not in self.failed:
            await self.sub(scope, receive, send)
            return
        spec, reason = BY_KEY[self.key], self.failed[self.key]
        if "/api/" in scope.get("path", "") or "/static/" in scope.get("path", ""):
            resp: Any = JSONResponse({"detail": f"{spec.label} is not working: {reason}"}, status_code=503)
        else:
            resp = HTMLResponse(
                render_error(spec.label, f"{spec.label} is not working ({reason}). "
                             "The rest of the console keeps working. See the console log for details."),
                status_code=503)
        await resp(scope, receive, send)


def render_error(title: str, message: str) -> str:
    """A tiny static page: no script, and no external text (the reason is our own exception name)."""
    from html import escape

    return ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            f"<title>{escape(title)} · Incident Console</title>"
            "<link rel=\"stylesheet\" href=\"/static/shared/base.css\"></head><body><div class=\"wrap\">"
            f"<h1>{escape(title)}</h1><p class=\"msg error\" role=\"alert\">{escape(message)}</p>"
            "<p><a href=\"/\">Back to the Incident Console</a></p></div></body></html>")


def build_console(rt: Runtime, host: str = "127.0.0.1") -> FastAPI:
    from sre_kit.dashboards import APPS

    guard = make_guard(CONSOLE, rt, host)
    subs = {key: create_app(BY_KEY[key], rt, guard, module, root=f"/{key}") for key, module in APPS.items()}
    failed: dict[str, str] = {}

    @asynccontextmanager
    async def lifespan(_: FastAPI):  # noqa: ANN202
        for key, sub in subs.items():
            try:
                start_tool(sub)
            except Exception as exc:  # noqa: BLE001 - one tool failing must not stop the console
                failed[key] = f"failed to start: {type(exc).__name__}"
                log.exception("%s failed to start", key)
        try:
            yield
        finally:
            for sub in subs.values():
                try:
                    stop_tool(sub)
                except Exception:  # noqa: BLE001
                    log.exception("stopping a tool failed")

    app = FastAPI(title="sre-kit Incident Console", docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)
    app.state.rt, app.state.subs, app.state.failed = rt, subs, failed
    app.mount("/static/shared", StaticFiles(directory=WEB / "shared"), name="shared")
    app.mount("/static/console", StaticFiles(directory=WEB / "console"), name="console")

    def overview_of(key: str) -> dict[str, Any]:
        if key not in subs:
            return dict(NOT_BUILT)
        if key in failed:
            return {"state": "unknown", "state_text": "Error", "attention": None, "error": failed[key],
                    "needs": "This tool failed to start. The others keep working.", "next_action": None}
        sub = subs[key]
        return safe_overview(sub.state.module, sub.state.ctx)

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        return render(guard, rt, request, WEB / "console" / "index.html",
                      {"ROOT": "", "TITLE": CONSOLE.name, "HEADING": CONSOLE.name, "QUESTION": CONSOLE.question,
                       "SHELL": "console"})

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "tool": "console", "mode": "demo" if rt.demo else "live",
                "tools": {k: ("failed" if k in failed else "ok") for k in subs}}

    add_auth_routes(app, guard, rt, title=CONSOLE.name, key="console")

    @app.get("/api/menu")
    def menu() -> dict[str, Any]:
        overviews = {t.key: overview_of(t.key) for t in TOOLS}
        return {"mode": "demo" if rt.demo else "live", "shell": "console", "login_required": guard.login_required,
                "menu": menu_entries(None, lambda k: f"/{k}/", overviews)}

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        cards = []
        for t in TOOLS:
            card = {"key": t.key, "number": t.number, "name": t.name, "label": t.label, "question": t.question,
                    "built": t.key in subs, "url": f"/{t.key}/" if t.key in subs else None}
            card.update(overview_of(t.key))
            cards.append(card)
        active = rt.store.list_incidents(status="active", limit=200)
        return {"mode": "demo" if rt.demo else "live",
                "cards": [c for c in cards if c["number"]], "response": next(c for c in cards if not c["number"]),
                "incidents": [actions.incident_view(i) for i in active]}

    @app.get("/api/progress/{incident_id}")
    def progress(incident_id: str) -> dict[str, Any]:
        rec = rt.store.get_incident(check_id(incident_id))
        steps = []
        for t in TOOLS:
            step = {"key": t.key, "number": t.number, "label": t.label, "built": t.key in subs,
                    "url": f"/{t.key}/?incident={rec.id}" if t.key in subs else None}
            if t.key not in subs:
                step.update(state="not_built", text="Not built yet")
            else:
                sub = subs[t.key]
                try:
                    step.update(sub.state.module.progress(sub.state.ctx, rec))
                except Exception as exc:  # noqa: BLE001
                    log.exception("progress of %s failed", t.key)
                    step.update(state="unknown", text=f"Could not check ({type(exc).__name__})")
            steps.append(step)
        return {"incident": actions.incident_view(rec), "steps": [s for s in steps if s["number"]],
                "response": next(s for s in steps if not s["number"])}

    @app.exception_handler(KeyError)
    async def not_found(_: Request, exc: KeyError) -> JSONResponse:
        return JSONResponse({"detail": "not found"}, status_code=404)

    for key, sub in subs.items():
        app.mount(f"/{key}", _ToolMount(key, sub, failed), name=f"tool-{key}")
    app.add_middleware(SecurityMiddleware, guard=guard)
    return app
