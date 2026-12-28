"""FastAPI Alertmanager webhook receiver (Stage 1 -> Stage 2).

Configuration (environment):

* ``SRE_KIT_DEMO=1``: use fixture metrics and the demo change store.
* ``SRE_KIT_PROMETHEUS_URL``: Prometheus or Thanos Query base URL (live mode).
* ``SRE_KIT_PROMETHEUS_TOKEN``: optional bearer token.
* ``SRE_KIT_HOME``: state directory (incident bundles, ``changes.db``).
* ``SRE_KIT_NO_LLM=1``: skip the LLM and use the deterministic analysis.
* ``SRE_KIT_WEBHOOK_TOKEN``: if set, require ``Authorization: Bearer <token>``.

Run with ``sre-kit serve`` or ``uvicorn sre_kit.api:app``.
"""

from __future__ import annotations

import hmac
import logging
import os
from typing import Any

from fastapi import BackgroundTasks, FastAPI, Header, HTTPException

from sre_kit.adapters.changes import ChangeStore
from sre_kit.adapters.prometheus import MetricsSource, PrometheusMetricsSource
from sre_kit.demo import demo_metrics, demo_store
from sre_kit.llm import LLMClient
from sre_kit.models import EvidenceBundle
from sre_kit.paths import incidents_dir, state_dir
from sre_kit.stages.s1_detect import actionable, handle_webhook, parse_webhook

log = logging.getLogger("sre_kit.api")
app = FastAPI(title="sre-incident-kit", version="0.1.0")


def _sources() -> tuple[MetricsSource, ChangeStore]:
    state = state_dir()
    if os.environ.get("SRE_KIT_DEMO") == "1":
        return demo_metrics(), demo_store(state)
    url = os.environ.get("SRE_KIT_PROMETHEUS_URL")
    if not url:
        raise HTTPException(503, "set SRE_KIT_PROMETHEUS_URL (or SRE_KIT_DEMO=1)")
    return PrometheusMetricsSource(url, token=os.environ.get("SRE_KIT_PROMETHEUS_TOKEN")), ChangeStore(state / "changes.db")


def _check_token(authorization: str | None) -> None:
    expected = os.environ.get("SRE_KIT_WEBHOOK_TOKEN")
    if expected and not hmac.compare_digest(authorization or "", f"Bearer {expected}"):
        raise HTTPException(401, "invalid webhook token")


def _run_triage(payload: dict[str, Any], metrics: MetricsSource, store: ChangeStore) -> None:
    llm = None if os.environ.get("SRE_KIT_NO_LLM") == "1" else LLMClient()
    try:
        for bundle in handle_webhook(payload, metrics, store, incidents_dir(state_dir()), llm=llm):
            top = bundle.top.change.id if bundle.top else None
            log.info("triaged %s: top candidate %s", bundle.incident.id, top)
    except Exception:  # background task: never crash the server, but surface the error
        log.exception("triage failed")
    finally:
        store.close()


@app.get("/healthz")
def healthz() -> dict[str, str]:
    """Liveness probe."""
    return {"status": "ok"}


@app.post("/webhook/alertmanager", status_code=202)
def alertmanager_webhook(
    payload: dict[str, Any],
    background: BackgroundTasks,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    """Accept an Alertmanager webhook; triage page/ticket incidents in the background."""
    _check_token(authorization)
    try:
        incidents = actionable(parse_webhook(payload))
    except ValueError as exc:
        raise HTTPException(422, f"invalid Alertmanager payload: {exc}") from exc
    if incidents:
        metrics, store = _sources()
        background.add_task(_run_triage, payload, metrics, store)
    return {
        "accepted": [
            {"id": i.id, "service": i.service, "severity": i.severity.value, "burn_rate": i.burn_rate}
            for i in incidents
        ],
        "triage": "scheduled" if incidents else "skipped (no page/ticket alerts)",
    }


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: str) -> dict[str, Any]:
    """Return a saved evidence bundle."""
    path = incidents_dir(state_dir()) / f"{incident_id}.json"
    if not path.is_file() or path.parent != incidents_dir(state_dir()):
        raise HTTPException(404, "incident not found")
    return EvidenceBundle.load(path).model_dump(mode="json")
