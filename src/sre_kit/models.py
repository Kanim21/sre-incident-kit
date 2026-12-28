"""Pydantic models shared by every stage.

The key boundary is :meth:`EvidenceBundle.llm_view`: the only data ever shown to the
LLM is that compact, already-scored view. Raw time series never leave Python.
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, Field


def utcnow() -> datetime:
    """Timezone-aware current UTC time."""
    return datetime.now(timezone.utc)


class FailureClass(str, Enum):
    """The failure families the correlator knows how to detect."""

    AUTH = "auth"  # 401/403: IAM, RBAC, rotated secret, expired token
    EDGE = "edge"  # 502/503: ingress, load balancer, upstream timeout
    SATURATION = "saturation"  # CPU/memory pinned at limit without a traffic explanation
    CANARY = "canary"  # canary error rate diverging from baseline
    UNKNOWN = "unknown"


class Severity(str, Enum):
    """Alert routing derived from multi-window burn rate."""

    PAGE = "page"  # >= 14.4x (2% of a 30d budget in 1h)
    TICKET = "ticket"  # >= 6x (5% of a 30d budget in 6h)
    INFO = "info"


class ChangeKind(str, Enum):
    """What kind of change a ChangeEvent represents."""

    DEPLOY = "deploy"
    SECRET = "secret"
    IAM = "iam"
    CONFIG = "config"
    INGRESS = "ingress"
    TERRAFORM = "terraform"
    FEATURE_FLAG = "feature_flag"


class ChangeEvent(BaseModel):
    """A deployment/config marker that might explain an incident."""

    id: str
    timestamp: AwareDatetime
    source: str = Field(description="argocd | kubectl | terraform | feature_flag | grafana | manual")
    service: str
    kind: ChangeKind
    diff_summary: str
    rollback_command: str | None = None
    metadata: dict[str, str] = Field(default_factory=dict)


class Incident(BaseModel):
    """A firing burn-rate alert, normalized."""

    id: str
    service: str
    namespace: str = "default"
    alertname: str
    severity: Severity
    burn_rate: float | None = None
    long_window: str | None = None
    short_window: str | None = None
    slo: str | None = None
    started_at: AwareDatetime
    summary: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)


class AnalysisWindows(BaseModel):
    """Baseline and incident windows used by the deterministic checks."""

    baseline_start: AwareDatetime
    baseline_end: AwareDatetime
    incident_start: AwareDatetime
    incident_end: AwareDatetime


class SignalReport(BaseModel):
    """Outcome of one deterministic check."""

    name: str
    failure_class: FailureClass
    fired: bool
    baseline: float | None = None
    observed: float | None = None
    threshold: str
    detail: str


class CandidateScore(BaseModel):
    """A change event with its correlation score."""

    rank: int
    change: ChangeEvent
    score: float
    proximity: float
    class_match: float
    service_match: float
    matched_class: FailureClass | None = None
    minutes_before_alert: float
    reasons: list[str] = Field(default_factory=list)


class Analysis(BaseModel):
    """Culprit summary, from the LLM (validated) or the deterministic fallback."""

    culprit_change_id: str | None
    failure_class: FailureClass
    confidence: Literal["low", "medium", "high"]
    confidence_rationale: str
    next_verification_command: str
    source: Literal["llm", "deterministic"]
    model: str | None = None
    notes: list[str] = Field(default_factory=list)


class MitigationAction(BaseModel):
    """One Stage 3 decision, appended to the incident file for Stage 4."""

    timestamp: AwareDatetime = Field(default_factory=utcnow)
    change_id: str | None
    command: str | None
    mode: Literal["dry-run", "executed", "declined", "failed", "unavailable"]
    exit_code: int | None = None
    output: str | None = None
    operator: str | None = None


class EvidenceBundle(BaseModel):
    """Everything known about an incident, saved as JSON between stages."""

    schema_version: str = "1"
    incident: Incident
    windows: AnalysisWindows
    signals: list[SignalReport]
    candidates: list[CandidateScore]
    analysis: Analysis | None = None
    mitigations: list[MitigationAction] = Field(default_factory=list)
    generated_at: AwareDatetime = Field(default_factory=utcnow)

    @property
    def top(self) -> CandidateScore | None:
        """Highest-ranked candidate, if any."""
        return self.candidates[0] if self.candidates else None

    def candidate(self, change_id: str) -> CandidateScore | None:
        """Look up a candidate by change id."""
        return next((c for c in self.candidates if c.change.id == change_id), None)

    def llm_view(self, max_candidates: int = 5) -> dict[str, Any]:
        """Compact, pre-scored view of the evidence: the only thing the LLM sees."""
        return {
            "incident": {
                "service": self.incident.service,
                "severity": self.incident.severity.value,
                "burn_rate": self.incident.burn_rate,
                "alert_started_at": self.incident.started_at.isoformat(),
            },
            "signals_fired": [
                {
                    "check": s.name,
                    "failure_class": s.failure_class.value,
                    "baseline": s.baseline,
                    "observed": s.observed,
                    "detail": s.detail,
                }
                for s in self.signals
                if s.fired
            ],
            "signals_quiet": [s.name for s in self.signals if not s.fired],
            "candidates": [
                {
                    "change_id": c.change.id,
                    "rank": c.rank,
                    "score": round(c.score, 3),
                    "minutes_before_alert": round(c.minutes_before_alert, 1),
                    "service": c.change.service,
                    "kind": c.change.kind.value,
                    "source": c.change.source,
                    "diff_summary": c.change.diff_summary,
                    "matched_class": c.matched_class.value if c.matched_class else None,
                }
                for c in self.candidates[:max_candidates]
            ],
        }

    def save(self, directory: Path) -> Path:
        """Write the bundle to ``<directory>/<incident id>.json`` and return the path."""
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{self.incident.id}.json"
        path.write_text(self.model_dump_json(indent=2) + "\n")
        return path

    @classmethod
    def load(cls, path: Path) -> EvidenceBundle:
        """Load a bundle previously written by :meth:`save`."""
        return cls.model_validate_json(path.read_text())


class Postmortem(BaseModel):
    """A rendered postmortem document."""

    incident_id: str
    filename: str
    markdown: str


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

#: Canonical series names every metrics source must provide (missing ones are tolerated).
RPS = "rps"
AUTH_ERRORS = "http_401_403_rps"
EDGE_ERRORS = "http_502_503_rps"
CPU_RATIO = "cpu_limit_ratio"
MEM_RATIO = "mem_limit_ratio"
CANARY_ERR = "canary_error_ratio"
BASELINE_ERR = "baseline_error_ratio"
SERIES_NAMES = (RPS, AUTH_ERRORS, EDGE_ERRORS, CPU_RATIO, MEM_RATIO, CANARY_ERR, BASELINE_ERR)


class MetricFrame(BaseModel):
    """Evenly spaced metric samples for one service. ``None`` marks a missing sample."""

    service: str
    start: AwareDatetime
    step_seconds: int = 60
    series: dict[str, list[float | None]]

    def _slice(self, name: str, start: datetime, end: datetime) -> list[float]:
        values = self.series.get(name)
        if not values:
            return []
        out: list[float] = []
        for i, v in enumerate(values):
            ts = self.start + timedelta(seconds=i * self.step_seconds)
            if start <= ts < end and v is not None and not math.isnan(v):
                out.append(float(v))
        return out

    def mean(self, name: str, start: datetime, end: datetime) -> float | None:
        """Mean of samples in ``[start, end)``, or None when there are none."""
        values = self._slice(name, start, end)
        return sum(values) / len(values) if values else None

    def max(self, name: str, start: datetime, end: datetime) -> float | None:
        """Max of samples in ``[start, end)``, or None when there are none."""
        values = self._slice(name, start, end)
        return max(values) if values else None

    @classmethod
    def load(cls, path: Path) -> MetricFrame:
        """Load a fixture file."""
        return cls.model_validate(json.loads(path.read_text()))
