"""Background signal polling.

Every ``poll.interval_seconds`` the poller evaluates every signal once, stores the
readings (Detection's board and trends read them), and, only when
``poll.open_incidents`` is true, turns a Firing check into a page incident through
the same path as an Alertmanager webhook (fingerprint ``poll:<check>:<service>``,
so repeats update one incident). A check that later reads Healthy sends a resolved
alert. Unknown never resolves anything: missing data is not recovery. Warnings are
stored but never open incidents.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime

from sre_kit.models import utcnow
from sre_kit.signals import CLUSTER, CheckResult
from sre_kit.stages.s1_detect import AlertmanagerWebhook, actionable, ingest_webhook

log = logging.getLogger("sre_kit.poller")

FIRING_KEY = "poll_firing"


@dataclass
class PollOutcome:
    at: datetime
    results: list[CheckResult]
    opened: list[str] = field(default_factory=list)
    resolved: list[str] = field(default_factory=list)
    error: str | None = None


def fingerprint(r: CheckResult) -> str:
    return f"poll:{r.check}:{r.service}"


def _alert(r: CheckResult, status: str, started: datetime, now: datetime) -> dict:
    labels = {"alertname": "SreKit_" + r.check.replace(".", "_"), "severity": "page", "source": "sre-kit-poller",
              "signal_group": r.group, "signal_check": r.check}
    if r.service != CLUSTER:
        labels["service"] = r.service
    return {
        "status": status,
        "labels": labels,
        "annotations": {"summary": f"{r.title}: {r.value_text()} ({r.threshold_text()})", "description": r.reason[:500]},
        "startsAt": started.isoformat(),
        "endsAt": now.isoformat() if status == "resolved" else None,
        "fingerprint": fingerprint(r),
    }


def poll_once(rt, now: datetime | None = None, *, triage: bool = True) -> PollOutcome:  # noqa: ANN001 - Runtime
    """Evaluate every signal once, store the readings, and open/resolve incidents if configured."""
    now = now or utcnow()
    results = rt.signal_engine().evaluate(now)
    rt.store.save_readings(results)
    out = PollOutcome(at=now, results=results)
    rt.store.set_meta("poll_last", {"at": now.isoformat(), "checks": len(results)})
    if not rt.config.poll.open_incidents:
        return out
    firing: dict[str, str] = dict(rt.store.get_meta(FIRING_KEY, {}))
    alerts, still = [], dict(firing)
    for r in results:
        fp = fingerprint(r)
        if r.state == "firing":
            started = datetime.fromisoformat(firing.get(fp, now.isoformat()))
            still[fp] = started.isoformat()
            alerts.append(_alert(r, "firing", started, now))
        elif r.state == "healthy" and fp in firing:
            alerts.append(_alert(r, "resolved", datetime.fromisoformat(firing[fp]), now))
            still.pop(fp, None)
            out.resolved.append(fp)
    if alerts:
        hook = AlertmanagerWebhook.model_validate({"status": "firing", "receiver": "sre-kit-poller", "alerts": alerts})
        result = ingest_webhook(hook, rt.store, config=rt.config)
        new = actionable(result.created)
        out.opened = [i.id for i in new]
        if triage:
            for inc in new:
                try:
                    rt.triage(inc.id, actor="poller")
                except Exception as exc:  # noqa: BLE001 - triage failure is recorded on the incident
                    log.warning("triage of %s failed: %s", inc.id, exc)
    rt.store.set_meta(FIRING_KEY, still)
    return out


class Poller(threading.Thread):
    """Daemon thread calling :func:`poll_once` on an interval. Errors are logged and kept, never fatal."""

    def __init__(self, open_runtime, interval: float) -> None:  # noqa: ANN001 - callable returning a Runtime
        super().__init__(name="sre-kit-poller", daemon=True)
        self.open_runtime, self.interval = open_runtime, interval
        self.stop_event = threading.Event()
        self.last: PollOutcome | None = None
        self.last_error: str | None = None

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                with self.open_runtime() as rt:
                    self.last = poll_once(rt)
                    self.last_error = None
            except Exception as exc:  # noqa: BLE001
                self.last_error = f"{type(exc).__name__}: {exc}"
                log.warning("signal poll failed: %s", self.last_error)
            self.stop_event.wait(self.interval)

    def stop(self) -> None:
        self.stop_event.set()
