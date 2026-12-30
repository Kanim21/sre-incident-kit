"""Shared fixtures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.fixture(autouse=True)
def _no_llm(monkeypatch: pytest.MonkeyPatch) -> None:
    """Point the LLM at a closed port so tests never depend on a running model."""
    monkeypatch.setenv("SRE_KIT_LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("SRE_KIT_LLM_TIMEOUT", "0.5")


@pytest.fixture
def demo_alert() -> dict:
    return json.loads((FIXTURES / "demo_alert.json").read_text())


@pytest.fixture(autouse=True)
def _no_scan_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevention scans use only the built-in checks unless a test opts in with fake tools."""
    monkeypatch.setenv("SRE_KIT_SCAN_TOOLS", "off")


RESPONSE_SECRETS = ("SRE_KIT_SLACK_BOT_TOKEN", "SRE_KIT_SLACK_APP_TOKEN", "SRE_KIT_TEAMS_WEBHOOK_URL",
                    "SRE_KIT_HEARTBEAT_URL", "SRE_KIT_NTFY_TOKEN", "SRE_KIT_TWILIO_AUTH_TOKEN",
                    "SRE_KIT_PAGERDUTY_ROUTING_KEY", "SRE_KIT_SMTP_PASSWORD")


@pytest.fixture(autouse=True)
def _no_real_sending(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test can reach a real pager, chat or heartbeat: their secrets are cleared and the paging loop is off.

    Response tests opt in with fake providers.
    """
    for name in RESPONSE_SECRETS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SRE_KIT_RESPONSE_WORKER", "off")
