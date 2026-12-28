"""FastAPI Alertmanager webhook receiver (Stage 1 -> Stage 2).

Every delivery is saved to the incident store *before* triage runs, so a triage
failure (Prometheus down, a crash) leaves a saved incident marked "Triage incomplete"
with the reason, never a lost alert.

Configuration: the YAML config (``--config``, ``$SRE_KIT_CONFIG`` or ``./sre-kit.yaml``)
plus the environment variables it documents. ``SRE_KIT_DEMO=1`` uses the demo database
and fixtures. When ``SRE_KIT_WEBHOOK_TOKEN`` (or ``server.webhook_token_env``) is set,
requests need ``Authorization: Bearer <token>``; ``sre-kit serve`` refuses to listen
beyond localhost without one.

Run with ``sre-kit serve`` or ``uvicorn sre_kit.api:app``.
"""

from __future__ import annotations

import hmac
import logging
import os
from typing import Any

from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request
from pydantic import ValidationError

from sre_kit.runtime import Runtime
from sre_kit.stages.s1_detect import AlertmanagerWebhook, actionable, ingest_webhook, triage_incident

log = logging.getLogger("sre_kit.api")
app = FastAPI(title="sre-incident-kit webhook receiver", version="0.2.0")


def _runtime() -> Runtime:
    return Runtime.open(demo=os.environ.get("SRE_KIT_DEMO") == "1",
                        no_llm=os.environ.get("SRE_KIT_NO_LLM") == "1")


def _check_token(rt: Runtime, authorization: str | None) -> None:
    expected = rt.config.server.webhook_token()
    if expected and not hmac.compare_digest((authorization or "").encode(), f"Bearer {expected}".encode()):
        raise HTTPException(401, "invalid webhook token")


def _run_triage(incident_ids: list[str]) -> None:
    rt = _runtime()
    try:
        for inc_id in incident_ids:
            bundle = triage_incident(rt.store, inc_id, rt.metrics(), rt.changes(), llm=rt.llm(), config=rt.config,
                                     actor="webhook")
            if bundle is not None:
                log.info("triaged %s: %s", inc_id, bundle.verdict)
    finally:
        rt.close()


@app.get("/healthz")
def healthz() -> dict[str, str]:
    """Liveness probe."""
    return {"status": "ok"}


@app.post("/webhook/alertmanager", status_code=202)
async def alertmanager_webhook(
    request: Request,
    background: BackgroundTasks,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    """Save an Alertmanager webhook, then triage new page/ticket incidents in the background."""
    rt = _runtime()
    try:
        _check_token(rt, authorization)
        body = await request.body()
        if len(body) > rt.config.server.max_body_bytes:
            raise HTTPException(413, "payload too large")
        try:
            hook = AlertmanagerWebhook.model_validate_json(body)
        except ValidationError as exc:
            raise HTTPException(422, f"invalid Alertmanager payload: {exc.error_count()} error(s)") from exc
        result = ingest_webhook(hook, rt.store, config=rt.config)
    finally:
        rt.close()
    new = actionable(result.created)
    if new:
        background.add_task(_run_triage, [i.id for i in new])
    return {
        "accepted": [
            {"id": i.id, "service": i.service, "severity": i.severity.value, "burn_rate": i.burn_rate,
             "unmapped": i.unmapped}
            for i in new
        ],
        "updated": sorted(set(result.updated)),
        "resolved": result.resolved,
        "skipped": result.skipped,
        "triage": "scheduled" if new else "skipped (no new page/ticket incidents)",
    }


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: str) -> dict[str, Any]:
    """The latest evidence for an incident, plus its record (status, triage state)."""
    with _runtime() as rt:
        rec = rt.store.find_incident(incident_id)
        if rec is None:
            raise HTTPException(404, "incident not found")
        bundle = rt.store.latest_evidence(incident_id)
        out: dict[str, Any] = bundle.model_dump(mode="json") if bundle else {"incident": rec.incident.model_dump(mode="json")}
        out["record"] = {"status": rec.status, "triage_status": rec.triage_status, "triage_error": rec.triage_error,
                         "alert_cleared": rec.alert_cleared}
        return out
