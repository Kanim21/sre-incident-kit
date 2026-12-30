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

from pydantic import AwareDatetime, BaseModel, Field, model_validator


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
    """Alert routing. Computed from multi-window burn rate unless the alert carries a label."""

    PAGE = "page"  # default: >= 14.4x (1h/5m) or >= 6x (6h/30m)
    TICKET = "ticket"  # default: >= 1x (3d/6h)
    INFO = "info"


SignalState = Literal["fired", "quiet", "unknown"]
Verdict = Literal["likely_change", "no_likely_change", "not_enough_data"]
VERDICT_TEXT = {
    "likely_change": "Likely contributing change",
    "no_likely_change": "No likely change found",
    "not_enough_data": "Not enough data",
}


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
    #: severity computed from the burn rate alone, kept beside the (possibly labeled) severity
    computed_severity: Severity | None = None
    severity_source: Literal["label", "burn_rate", "default", "manual"] = "burn_rate"
    #: True when no label could be mapped to a service
    unmapped: bool = False
    fingerprint: str | None = None
    source: Literal["alertmanager", "manual", "poll", "argocd", "gameday"] = "alertmanager"


class AnalysisWindows(BaseModel):
    """Baseline and incident windows used by the deterministic checks."""

    baseline_start: AwareDatetime
    baseline_end: AwareDatetime
    incident_start: AwareDatetime
    incident_end: AwareDatetime


class SignalReport(BaseModel):
    """Outcome of one deterministic check: fired, quiet or unknown (missing data is never quiet)."""

    name: str
    failure_class: FailureClass
    state: SignalState
    baseline: float | None = None
    observed: float | None = None
    threshold: str
    detail: str
    group: str | None = None
    query: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _from_v1(cls, data: Any) -> Any:
        """Accept bundles saved before tri-state signals (``fired: bool``)."""
        if isinstance(data, dict) and "state" not in data and "fired" in data:
            data = dict(data)
            fired = data.pop("fired")
            no_data = "no " in str(data.get("detail", "")) and data.get("observed") is None
            data["state"] = "fired" if fired else ("unknown" if no_data else "quiet")
        return data

    @property
    def fired(self) -> bool:
        """True only when the check fired."""
        return self.state == "fired"

    @property
    def unknown(self) -> bool:
        """True when the data needed for the check was missing."""
        return self.state == "unknown"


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
    mode: Literal["preview", "dry-run", "executed", "declined", "failed", "unavailable", "refused", "recovery",
                  "simulated", "manual", "approved"]
    exit_code: int | None = None
    output: str | None = None
    operator: str | None = None
    #: for mode="recovery": Recovered / Not recovered / Unknown, and when recovery was seen
    recovery: Literal["Recovered", "Not recovered", "Unknown"] | None = None
    recovered_at: AwareDatetime | None = None


class Measurements(BaseModel):
    """Values measured from metrics during triage (used by the postmortem, never estimated)."""

    total_requests: float | None = None
    failed_requests: float | None = None
    error_ratio: float | None = None
    baseline_rps: float | None = None
    window_minutes: float | None = None
    #: first sample over threshold of a fired error signal (estimated from the data)
    onset_at: AwareDatetime | None = None
    recovered_at: AwareDatetime | None = None
    notes: list[str] = Field(default_factory=list)


class LogPattern(BaseModel):
    """Error-log lines grouped by pattern (already redacted)."""

    pattern: str
    count: int
    baseline_count: int = 0
    example: str = ""


class LogEvidence(BaseModel):
    """Error-log counts by pattern in the incident window against the baseline."""

    state: SignalState = "unknown"
    backend: str = "loki"
    query: str = ""
    reason: str = ""
    total: int = 0
    baseline_total: int = 0
    truncated: bool = False
    patterns: list[LogPattern] = Field(default_factory=list)


class TraceRef(BaseModel):
    """One slow or failed trace, with a link to open it."""

    trace_id: str
    root: str = ""
    duration_ms: float | None = None
    started_at: AwareDatetime | None = None
    kind: Literal["error", "slow"] = "error"
    url: str | None = None


class TraceEvidence(BaseModel):
    """Slow or failed traces found in the incident window."""

    state: SignalState = "unknown"
    backend: str = "tempo"
    query: str = ""
    reason: str = ""
    traces: list[TraceRef] = Field(default_factory=list)


class SymptomCheck(BaseModel):
    """One check inside a symptom group, already judged (by Python or PromQL)."""

    check: str
    title: str
    service: str
    state: SignalState
    value: str = ""
    reason: str = ""
    source: str = "triage"


class SymptomGroup(BaseModel):
    """One signal group for the incident's service: fired, quiet or unknown, with the reason."""

    group: str
    title: str
    state: SignalState
    detail: str
    checks: list[SymptomCheck] = Field(default_factory=list)


class Symptom(BaseModel):
    """What is failing, from every signal group (missing data is unknown, never quiet)."""

    headline: str
    groups: list[SymptomGroup] = Field(default_factory=list)
    #: why the detection signals could not be evaluated, when they could not
    detection_error: str | None = None


class OnsetEstimate(BaseModel):
    """When the symptoms started: from the data, or assumed (with the reason)."""

    at: AwareDatetime
    method: Literal["data", "assumed"]
    detail: str
    series: str | None = None
    #: minutes between onset and the alert
    minutes_before_alert: float = 0.0


class ScopeValue(BaseModel):
    """One label value (an endpoint, a version, a pod...) and how its error ratio moved."""

    value: str
    baseline_ratio: float | None = None
    observed_ratio: float | None = None
    observed_rps: float | None = None
    affected: bool = False


class ScopeDimension(BaseModel):
    """Which values of one dimension are affected and which are not."""

    dimension: Literal["services", "clusters", "endpoints", "versions", "pods"]
    label: str = ""
    state: Literal["known", "unknown", "not_connected"] = "unknown"
    reason: str = ""
    query: str = ""
    affected: list[ScopeValue] = Field(default_factory=list)
    unaffected: list[ScopeValue] = Field(default_factory=list)


class DependencyStatus(BaseModel):
    """A configured upstream (caller) or downstream (dependency) service and its state."""

    service: str
    direction: Literal["depends_on", "called_by"]
    state: SignalState
    detail: str


class DependencyReport(BaseModel):
    """Whether the fault starts in this service or elsewhere."""

    conclusion: Literal["here", "elsewhere", "unknown", "not_configured"]
    detail: str
    services: list[DependencyStatus] = Field(default_factory=list)


class LoadReport(BaseModel):
    """Traffic surge or fault: request rate and error ratio, baseline against incident."""

    verdict: Literal["surge", "fault", "surge_and_fault", "neither", "unknown"]
    detail: str
    baseline_rps: float | None = None
    observed_rps: float | None = None
    baseline_error_ratio: float | None = None
    observed_error_ratio: float | None = None
    peak_saturation: float | None = None
    saturation_series: str | None = None


class PastIncident(BaseModel):
    """An earlier incident that looks like this one, and what fixed it."""

    incident_id: str
    service: str
    started_at: AwareDatetime
    similarity: float
    matched: list[str] = Field(default_factory=list)
    fix: str
    verdict: str | None = None


class RuledOut(BaseModel):
    """A suspect change a person ruled out: kept visible, never ranked."""

    change_id: str
    reason: str
    by: str
    at: AwareDatetime
    candidate: CandidateScore | None = None


class Finding(BaseModel):
    """Something a person found, added to the evidence (shown as theirs, never scored)."""

    text: str
    stance: Literal["supports", "contradicts", "context"] = "context"
    change_id: str | None = None
    by: str
    at: AwareDatetime


class VerdictDetail(BaseModel):
    """The verdict's evidence: for, against, what couldn't be checked, and a read-only confirm command."""

    evidence_for: list[str] = Field(default_factory=list)
    evidence_against: list[str] = Field(default_factory=list)
    not_checked: list[str] = Field(default_factory=list)
    #: findings people added as context (neither for nor against)
    context: list[str] = Field(default_factory=list)
    confirm_command: str = ""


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
    #: deterministic verdict; ``likely_change_id`` is set only when the evidence supports it
    verdict: Verdict = "not_enough_data"
    verdict_reasons: list[str] = Field(default_factory=list)
    likely_change_id: str | None = None
    #: changes made after symptoms began: shown separately, never a cause
    later_changes: list[ChangeEvent] = Field(default_factory=list)
    measurements: Measurements = Field(default_factory=Measurements)
    triage_error: str | None = None
    #: error logs by pattern and slow/failed traces (None = backend not configured)
    logs: LogEvidence | None = None
    traces: TraceEvidence | None = None
    #: Phase 5 triage tiles (None in bundles saved before them)
    symptom: Symptom | None = None
    onset: OnsetEstimate | None = None
    scope: list[ScopeDimension] = Field(default_factory=list)
    dependencies: DependencyReport | None = None
    capacity: LoadReport | None = None
    past_incidents: list[PastIncident] = Field(default_factory=list)
    ruled_out: list[RuledOut] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    verdict_detail: VerdictDetail | None = None
    #: the scoring weights used, so the full score breakdown can be shown
    weights: dict[str, float] = Field(default_factory=dict)
    #: set when the store saved it
    evidence_id: int | None = None

    @property
    def top(self) -> CandidateScore | None:
        """Highest-ranked candidate, if any (not necessarily a likely cause: see ``likely``)."""
        return self.candidates[0] if self.candidates else None

    @property
    def likely(self) -> CandidateScore | None:
        """The likely contributing change, only when the verdict supports one."""
        return self.candidate(self.likely_change_id) if self.likely_change_id else None

    @property
    def verdict_text(self) -> str:
        """Human text for the verdict."""
        return VERDICT_TEXT[self.verdict]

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
                if s.state == "fired"
            ],
            "signals_quiet": [s.name for s in self.signals if s.state == "quiet"],
            "signals_unknown": [{"check": s.name, "reason": s.detail} for s in self.signals if s.state == "unknown"],
            "verdict": self.verdict,
            "likely_change_id": self.likely_change_id,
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
            "error_log_patterns": [
                {"pattern": p.pattern, "count": p.count, "baseline_count": p.baseline_count}
                for p in (self.logs.patterns[:5] if self.logs else [])
            ],
            "traces": [
                {"kind": t.kind, "root": t.root, "duration_ms": t.duration_ms}
                for t in (self.traces.traces[:5] if self.traces else [])
            ],
            "symptom_groups_fired": [g.group for g in (self.symptom.groups if self.symptom else []) if g.state == "fired"],
            "onset": {"at": self.onset.at.isoformat(), "method": self.onset.method} if self.onset else None,
            "load": self.capacity.verdict if self.capacity else None,
            "dependencies": self.dependencies.conclusion if self.dependencies else None,
            "ruled_out_change_ids": [r.change_id for r in self.ruled_out],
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
