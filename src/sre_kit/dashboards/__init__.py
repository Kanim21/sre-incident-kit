"""The dashboards: seven separate tools, joined by the Incident Console.

``build_console`` serves every built tool under one address (``sre-kit ui``, port 8000).
``build_app`` serves one tool alone on its own port (``sre-kit ui <tool>``).
"""

from __future__ import annotations

from types import ModuleType

from fastapi import FastAPI

from sre_kit.dashboards import detection, learning, mitigation, prevention, response, triage, verification
from sre_kit.dashboards.tools import BY_KEY, CONSOLE, TOOLS, ToolSpec

#: tool key -> module providing routes, coverage, overview, progress and optional start/stop
APPS: dict[str, ModuleType] = {"detection": detection, "triage": triage, "mitigation": mitigation,
                               "learning": learning, "prevention": prevention, "verification": verification,
                               "response": response}

__all__ = ["APPS", "BY_KEY", "CONSOLE", "TOOLS", "ToolSpec", "build_app", "build_console"]


def build_app(key: str, rt, host: str = "127.0.0.1") -> FastAPI:  # noqa: ANN001 - Runtime
    """One tool running alone, protected by its own guard."""
    from sre_kit.dashboards.base import create_app, make_guard

    spec = BY_KEY[key]
    return create_app(spec, rt, make_guard(spec, rt, host), APPS[key])


def build_console(rt, host: str = "127.0.0.1") -> FastAPI:  # noqa: ANN001 - Runtime
    """Every built tool under one address, with one menu, sign-in and status line."""
    from sre_kit.dashboards.console import build_console as build

    return build(rt, host)
