"""Stage 1 API: webhook -> triage -> saved bundle."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sre_kit.api import app


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("SRE_KIT_HOME", str(tmp_path))
    monkeypatch.setenv("SRE_KIT_DEMO", "1")
    monkeypatch.setenv("SRE_KIT_NO_LLM", "1")
    return TestClient(app)


def test_webhook_triggers_triage(client: TestClient, demo_alert: dict) -> None:
    resp = client.post("/webhook/alertmanager", json=demo_alert)
    assert resp.status_code == 202
    [accepted] = resp.json()["accepted"]
    assert accepted["severity"] == "page"
    bundle = client.get(f"/incidents/{accepted['id']}").json()
    assert bundle["candidates"][0]["change"]["id"] == "chg-checkout-payment-secret"


def test_webhook_token(client: TestClient, demo_alert: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SRE_KIT_WEBHOOK_TOKEN", "s3cret")
    assert client.post("/webhook/alertmanager", json=demo_alert).status_code == 401
    ok = client.post("/webhook/alertmanager", json=demo_alert, headers={"Authorization": "Bearer s3cret"})
    assert ok.status_code == 202


def test_bad_payload_and_unknown_incident(client: TestClient) -> None:
    assert client.post("/webhook/alertmanager", json={"status": "firing"}).status_code == 422
    assert client.get("/incidents/nope").status_code == 404
