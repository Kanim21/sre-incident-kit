"""One YAML configuration file for every integration, plus environment-variable overrides.

Secrets are never stored here. Each integration names the *environment variable* that
holds its token (``token_env``); the value is read at call time and never logged,
saved or returned by the API. Unknown keys are rejected so typos are caught by
``sre-kit doctor`` instead of being silently ignored.

Lookup order for the file: ``--config``, ``$SRE_KIT_CONFIG``, ``./sre-kit.yaml``.
With no file at all the defaults apply, which is enough for the dashboard and demo.
"""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from sre_kit.models import Severity

#: Kubernetes object names (DNS-1123 subdomain, conservative).
NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")


class ConfigError(ValueError):
    """The configuration file is missing, unreadable or invalid."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Endpoint(_Model):
    """An HTTP integration. ``token_env`` names the env var holding its bearer token."""

    url: str | None = None
    token_env: str | None = None
    timeout_seconds: float = 10.0

    def token(self) -> str | None:
        """The token from the environment (never stored)."""
        return os.environ.get(self.token_env) if self.token_env else None

    @property
    def configured(self) -> bool:
        """True when a URL is set."""
        return bool(self.url)


class LLMSettings(_Model):
    """Local or OpenAI-compatible model used only to explain scored evidence."""

    enabled: bool = True
    base_url: str = "http://localhost:11434/v1"
    model: str = "llama3.2"
    api_key_env: str | None = "SRE_KIT_LLM_API_KEY"
    timeout_seconds: float = 30.0


class BurnRateRule(_Model):
    """Multi-window burn-rate threshold. The first rule (highest burn) that matches wins."""

    severity: Severity
    burn_rate: float
    long_window: str | None = None
    short_window: str | None = None


#: SRE Workbook defaults for a 30-day SLO.
DEFAULT_BURN_RULES = [
    BurnRateRule(severity=Severity.PAGE, burn_rate=14.4, long_window="1h", short_window="5m"),
    BurnRateRule(severity=Severity.PAGE, burn_rate=6.0, long_window="6h", short_window="30m"),
    BurnRateRule(severity=Severity.TICKET, burn_rate=1.0, long_window="3d", short_window="6h"),
]


class AlertMappingConfig(_Model):
    """How alerts are turned into incidents for a service."""

    service_labels: list[str] = Field(default_factory=lambda: ["service", "app", "job", "app_kubernetes_io_name"])
    #: ``label -> {value or glob -> service}``, e.g. ``{"slo": {"checkout-*": "checkout"}}``.
    label_map: dict[str, dict[str, str]] = Field(default_factory=dict)
    respect_severity_label: bool = True
    burn_rate_rules: list[BurnRateRule] = Field(default_factory=lambda: list(DEFAULT_BURN_RULES))

    def service_for(self, labels: dict[str, str]) -> str | None:
        """The service an alert belongs to, or None when nothing matches."""
        for key in self.service_labels:
            if labels.get(key):
                return labels[key]
        for label, mapping in self.label_map.items():
            value = labels.get(label)
            if value is None:
                continue
            if value in mapping:
                return mapping[value]
            for pattern, service in mapping.items():
                if fnmatch.fnmatchcase(value, pattern):
                    return service
        return None


class ScaleLimits(_Model):
    """Replica bounds for ``kubectl scale``."""

    min_replicas: int = Field(default=1, ge=1)
    max_replicas: int = Field(default=20, ge=1)


class Threshold(_Model):
    """Override for a signal check's thresholds (``warn`` = Warning, ``fire`` = Firing)."""

    warn: float | None = None
    fire: float | None = None


class ServiceConfig(_Model):
    """One service: where it runs, what may be rolled back, and how to query it."""

    namespace: str = "default"
    slo_target: float = Field(default=0.999, gt=0, lt=1)
    #: PromQL label matchers that select this service's HTTP series; default ``service="<name>"``
    selector: str | None = None
    #: requests slower than this are "slow" for the latency SLI; must be a histogram bucket boundary
    latency_threshold_seconds: float = Field(default=0.5, gt=0)
    latency_slo_target: float = Field(default=0.99, gt=0, lt=1)
    #: blackbox probe targets (the ``instance`` label), e.g. https://shop.example.com/healthz
    probe_targets: list[str] = Field(default_factory=list)
    #: LogQL stream selector; default ``{namespace="<ns>", app="<name>"}``
    log_selector: str | None = None
    #: service.name in traces; default the service name
    trace_service: str | None = None
    #: canary checks run when Argo Rollouts are listed, or when this is true
    canary: bool | None = None
    #: per-check threshold overrides, keyed by check id (``errors.http_5xx``)
    thresholds: dict[str, Threshold] = Field(default_factory=dict)
    argocd_apps: list[str] = Field(default_factory=list)
    deployments: list[str] = Field(default_factory=list)
    #: Argo Rollouts objects that may be aborted
    rollouts: list[str] = Field(default_factory=list)
    scale: ScaleLimits = Field(default_factory=ScaleLimits)
    runbook_url: str | None = None
    #: PromQL overrides per canonical series name (see ``adapters/prometheus.py``).
    queries: dict[str, str] = Field(default_factory=dict)
    #: services this one calls (downstream); Triage checks them to say where a fault starts
    depends_on: list[str] = Field(default_factory=list)
    #: services that call this one (upstream); their failures are shown as impact
    called_by: list[str] = Field(default_factory=list)
    #: GitHub repository ("owner/name") holding this service's deploy config, for a Git revert
    git_repo: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
    #: how to fail over, as text to copy (failover is never run by the kit)
    failover: str | None = Field(default=None, max_length=2000)

    @field_validator("namespace")
    @classmethod
    def _ns(cls, v: str) -> str:
        if not NAME_RE.match(v):
            raise ValueError(f"invalid namespace {v!r}")
        return v

    @field_validator("probe_targets")
    @classmethod
    def _targets(cls, v: list[str]) -> list[str]:
        for t in v:
            if "`" in t or not t.strip():
                raise ValueError(f"invalid probe target {t!r}")
        return v

    @field_validator("argocd_apps", "deployments", "rollouts", "depends_on", "called_by")
    @classmethod
    def _names(cls, v: list[str]) -> list[str]:
        for name in v:
            if not NAME_RE.match(name):
                raise ValueError(f"invalid name {name!r}")
        return v


class LearningSettings(_Model):
    """Learning: where your ADRs live (read only, for numbering) and when trends mean something."""

    #: folder of your existing ``NNNN-title.md`` ADRs; read to number new drafts, never written
    adr_dir: str | None = None
    #: fewer incidents than this and the Trends tile says it can't draw a conclusion
    min_trend_incidents: int = Field(default=5, ge=2, le=100)


class TriageSettings(_Model):
    """Triage: where to look for the onset, which labels split the scope, and what a surge is."""

    #: how far before the alert to look for the first bad sample
    onset_search_minutes: int = Field(default=60, ge=10, le=360)
    #: metric labels that split requests by cluster, endpoint, version and pod
    scope_labels: dict[str, str] = Field(default_factory=lambda: {
        "clusters": "cluster", "endpoints": "route", "versions": "version", "pods": "pod"})
    #: request rate at or above this multiple of the baseline is a traffic surge
    surge_ratio: float = Field(default=1.5, gt=1)

    @field_validator("scope_labels")
    @classmethod
    def _labels(cls, v: dict[str, str]) -> dict[str, str]:
        allowed = {"clusters", "endpoints", "versions", "pods"}
        for dim, label in v.items():
            if dim not in allowed:
                raise ValueError(f"unknown scope dimension {dim!r}: use {sorted(allowed)}")
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$", label):
                raise ValueError(f"invalid label name {label!r}")
        return v


class ExecutionConfig(_Model):
    """Execution is off unless enabled here; every run still needs a fresh human approval."""

    enabled: bool = False
    kube_context: str | None = None
    approval_ttl_seconds: int = Field(default=300, ge=30, le=300)
    command_timeout_seconds: int = Field(default=300, ge=10, le=1800)
    recovery_window_minutes: int = Field(default=5, ge=1, le=60)


class ScanConfig(_Model):
    """Folders the dashboard may scan for guardrail findings."""

    paths: list[str] = Field(default_factory=list)
    #: the label an alert needs so it routes to an owner
    service_label: str = Field(default="service", pattern=r"^[a-zA-Z_][a-zA-Z0-9_]*$")
    #: a runbook_url starting with this is a file in the scanned folders (the rest of the URL is its path)
    runbook_base_url: str | None = None
    #: scrape jobs defined outside the scanned folders (so queries for them aren't flagged)
    extra_jobs: list[str] = Field(default_factory=list)
    #: use kustomize, helm, kube-linter, promtool and a Terraform scanner when installed
    external_tools: bool = True
    tool_timeout_seconds: int = Field(default=120, ge=5, le=900)


class PollConfig(_Model):
    """Background signal polling for fleet health."""

    enabled: bool = True
    interval_seconds: int = Field(default=60, ge=10)
    open_incidents: bool = False  # open an incident when a polled signal fires and none is open


class SignalSettings(_Model):
    """Detection signal behaviour shared by every service."""

    #: check ids to turn off (shown as "Not configured (turned off)"), e.g. ``telemetry.otel_logs``
    disabled: list[str] = Field(default_factory=list)
    stale_after_seconds: int = Field(default=300, ge=30)
    trend_minutes: int = Field(default=30, ge=5, le=360)
    step_seconds: int = Field(default=60, ge=10)
    argocd_out_of_sync_grace_seconds: int = Field(default=300, ge=0)
    argocd_degraded_grace_seconds: int = Field(default=120, ge=0)
    tls_ticket_days: float = Field(default=14, gt=0)
    tls_page_days: float = Field(default=3, gt=0)
    #: global threshold overrides by check id; per-service overrides win
    thresholds: dict[str, Threshold] = Field(default_factory=dict)


class TempoEndpoint(Endpoint):
    """Tempo; ``trace_url`` builds a link to one trace (``${trace_id}`` is substituted).

    ``api: jaeger`` reads Jaeger's query API v3 instead (the OpenTelemetry Demo's traces).
    """

    trace_url: str | None = None
    api: Literal["tempo", "jaeger"] = "tempo"


class PrometheusEndpoint(Endpoint):
    """Prometheus. ``triage_queries`` replaces Triage's own series queries by name (rps,
    http_401_403_rps, http_502_503_rps, cpu_limit_ratio, mem_limit_ratio, canary_error_ratio,
    baseline_error_ratio), for metrics that aren't named ``http_requests_total``."""

    triage_queries: dict[str, str] = Field(default_factory=dict)

    @field_validator("triage_queries")
    @classmethod
    def _known_series(cls, v: dict[str, str]) -> dict[str, str]:
        from sre_kit.adapters.prometheus import DEFAULT_QUERIES

        unknown = sorted(set(v) - set(DEFAULT_QUERIES))
        if unknown:
            raise ValueError(f"unknown Triage series {unknown}; one of {sorted(DEFAULT_QUERIES)}")
        return v


class LokiEndpoint(Endpoint):
    """Loki; ``api: opensearch`` reads OpenSearch logs instead (the OpenTelemetry Demo's logs).

    For OpenSearch a service's ``log_selector`` should render to its service name, which is
    matched against ``service_field`` in ``index``.
    """

    api: Literal["loki", "opensearch"] = "loki"
    index: str = "otel-logs-*"
    service_field: str = "resource.service.name"


class VerificationConfig(_Model):
    """The alert-path check: a labeled test alert sent through Alertmanager after a person confirms."""

    alertmanager: Endpoint = Field(default_factory=lambda: Endpoint(token_env="SRE_KIT_ALERTMANAGER_TOKEN"))
    #: the service the test alert names (default: the first configured service)
    test_service: str | None = None
    alert_path_timeout_seconds: int = Field(default=180, ge=10, le=1800)


_PHONE = r"^\+[1-9][0-9]{6,14}$"
_KEY = r"^[a-z0-9][a-z0-9_-]{0,39}$"
PAGE_CHANNELS = ("ntfy", "email", "sms", "voice")


def _valid_tz(name: str) -> str:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError(f"unknown time zone {name!r} (use an IANA name such as Europe/London)") from None
    return name


class PersonConfig(_Model):
    """Someone who can be paged. Contact details are not secrets, but the dashboard shows them masked."""

    name: str = Field(min_length=1, max_length=64, pattern=r"^[\w .'-]{1,64}$")
    timezone: str = "UTC"
    ntfy_topic: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,64}$")
    email: str | None = Field(default=None, pattern=r"^[^@\s]{1,64}@[^@\s]{1,190}$")
    phone: str | None = Field(default=None, pattern=_PHONE)
    #: the Slack member id (U0123ABCD), used for /incident permissions and invites
    slack_user: str | None = Field(default=None, pattern=r"^[UW][A-Z0-9]{2,20}$")
    #: how to page this person, tried together at each step
    channels: list[str] = Field(default_factory=lambda: ["ntfy"])

    _tz = field_validator("timezone")(lambda cls, v: _valid_tz(v))

    @field_validator("channels")
    @classmethod
    def _channels(cls, v: list[str]) -> list[str]:
        bad = [c for c in v if c not in PAGE_CHANNELS]
        if bad:
            raise ValueError(f"unknown channel {bad[0]!r}: use {', '.join(PAGE_CHANNELS)}")
        return v


class RotationConfig(_Model):
    """A rotation: members take turns, ``shift_hours`` each, starting at ``start`` (wall-clock time in
    ``timezone``). Shifts that are whole days hand over at the same local time across daylight saving."""

    timezone: str = "UTC"
    start: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}$")
    shift_hours: int = Field(default=168, ge=1, le=24 * 28)
    members: list[str] = Field(default_factory=list)
    #: cover only these local hours each day ("09:00-17:00"); outside them this rotation has no one
    hours: str | None = Field(default=None, pattern=r"^\d{2}:\d{2}-\d{2}:\d{2}$")
    #: cover only these days (mon..sun); empty means every day
    days: list[str] = Field(default_factory=list)

    _tz = field_validator("timezone")(lambda cls, v: _valid_tz(v))

    @field_validator("days")
    @classmethod
    def _days(cls, v: list[str]) -> list[str]:
        names = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
        bad = [d for d in v if d not in names]
        if bad:
            raise ValueError(f"unknown day {bad[0]!r}: use {', '.join(names)}")
        return v


class EscalationStep(_Model):
    """Page these targets ("rotation:primary", "person:alice"), then wait for an acknowledgment."""

    targets: list[str] = Field(min_length=1, max_length=10)
    wait_minutes: int = Field(default=5, ge=1, le=240)


class EmailSettings(_Model):
    """SMTP for email pages. The password comes from ``password_env`` only."""

    host: str | None = None
    port: int = Field(default=587, ge=1, le=65535)
    username: str | None = None
    password_env: str | None = "SRE_KIT_SMTP_PASSWORD"
    sender: str | None = None
    starttls: bool = True
    timeout_seconds: float = 10.0


class TwilioSettings(_Model):
    """Twilio SMS and voice. The auth token comes from ``auth_token_env`` only."""

    account_sid: str | None = Field(default=None, pattern=r"^AC[0-9a-fA-F]{32}$")
    auth_token_env: str = "SRE_KIT_TWILIO_AUTH_TOKEN"
    from_number: str | None = Field(default=None, pattern=_PHONE)
    api_url: str = "https://api.twilio.com"
    timeout_seconds: float = 10.0


class PagerDutySettings(_Model):
    """Hand paging off to PagerDuty (Events API v2). The routing key comes from ``routing_key_env``."""

    routing_key_env: str = "SRE_KIT_PAGERDUTY_ROUTING_KEY"
    api_url: str = "https://events.pagerduty.com"
    timeout_seconds: float = 10.0


class SlackSettings(_Model):
    """Slack in Socket Mode (no public address). Tokens come from the environment only.
    Every /incident command is checked against ``allowed_users`` and ``allowed_channels``."""

    enabled: bool = False
    bot_token_env: str = "SRE_KIT_SLACK_BOT_TOKEN"
    app_token_env: str = "SRE_KIT_SLACK_APP_TOKEN"
    api_url: str = "https://slack.com/api"
    allowed_users: list[str] = Field(default_factory=list)
    #: channels where /incident works (incident channels the kit creates or links are added automatically)
    allowed_channels: list[str] = Field(default_factory=list)
    channel_prefix: str = Field(default="inc-", pattern=r"^[a-z0-9_-]{0,20}$")
    #: where new incidents and updates are announced (a channel id)
    announce_channel: str | None = Field(default=None, pattern=r"^[CG][A-Z0-9]{2,20}$")
    timeout_seconds: float = 10.0


class TeamsSettings(_Model):
    """Microsoft Teams: outgoing notifications through an incoming-webhook URL (a secret: from the environment)."""

    enabled: bool = False
    webhook_url_env: str = "SRE_KIT_TEAMS_WEBHOOK_URL"
    timeout_seconds: float = 10.0


class HeartbeatSettings(_Model):
    """A regular request to an external monitor you choose (Healthchecks.io, Uptime Kuma push, Better Stack…),
    so something outside this tool alerts you when it stops. The URL usually holds a secret: environment only."""

    url_env: str = "SRE_KIT_HEARTBEAT_URL"
    interval_seconds: int = Field(default=60, ge=15, le=3600)
    timeout_seconds: float = 10.0


class StatusComponent(_Model):
    """One component of the status page, and the services whose incidents affect it."""

    name: str = Field(min_length=1, max_length=80)
    services: list[str] = Field(default_factory=list)


class StatusPageSettings(_Model):
    """The static status site (public and internal versions)."""

    title: str = Field(default="Service status", max_length=80)
    components: dict[str, StatusComponent] = Field(default_factory=dict)
    #: where `sre-kit response status-page` writes the sites (default: <state>/status-site)
    output_dir: str | None = None
    #: the address the public site is hosted at (used for links in the RSS feed)
    public_url: str | None = None
    #: publish responder updates to the internal page without a person approving each one
    internal_auto: bool = False
    history_days: int = Field(default=90, ge=1, le=730)


class ResponseConfig(_Model):
    """Phase 10: on-call, paging, Slack and Teams, updates and the status page."""

    #: the console's address, put in pages and chat messages so people can find the incident
    console_url: str | None = None
    page_severities: list[Severity] = Field(default_factory=lambda: [Severity.PAGE])
    #: "pagerduty" hands paging to PagerDuty instead of the built-in escalation
    handoff: str = Field(default="none", pattern=r"^(none|pagerduty)$")
    max_pages_per_hour: int = Field(default=30, ge=1, le=1000)
    update_interval_minutes: int = Field(default=30, ge=5, le=1440)
    people: dict[str, PersonConfig] = Field(default_factory=dict)
    rotations: dict[str, RotationConfig] = Field(default_factory=dict)
    escalation: list[EscalationStep] = Field(default_factory=list)
    ntfy: Endpoint = Field(default_factory=lambda: Endpoint(token_env="SRE_KIT_NTFY_TOKEN"))
    email: EmailSettings = Field(default_factory=EmailSettings)
    twilio: TwilioSettings = Field(default_factory=TwilioSettings)
    pagerduty: PagerDutySettings = Field(default_factory=PagerDutySettings)
    slack: SlackSettings = Field(default_factory=SlackSettings)
    teams: TeamsSettings = Field(default_factory=TeamsSettings)
    heartbeat: HeartbeatSettings = Field(default_factory=HeartbeatSettings)
    status_page: StatusPageSettings = Field(default_factory=StatusPageSettings)

    @field_validator("people", "rotations")
    @classmethod
    def _keys(cls, v: dict[str, Any]) -> dict[str, Any]:
        bad = [k for k in v if not re.match(_KEY, k)]
        if bad:
            raise ValueError(f"key {bad[0]!r}: use lowercase letters, digits, '_' and '-'")
        return v

    def model_post_init(self, _: Any) -> None:
        for name, rot in self.rotations.items():
            for m in rot.members:
                if m not in self.people:
                    raise ValueError(f"rotations.{name}: member {m!r} is not in response.people")
        for i, step in enumerate(self.escalation):
            for t in step.targets:
                kind, _, key = t.partition(":")
                pool = {"rotation": self.rotations, "person": self.people}.get(kind)
                if pool is None or key not in pool:
                    raise ValueError(f"escalation[{i}]: target {t!r} must be rotation:<name> or person:<key> "
                                     "naming one in this file")


class ServerConfig(_Model):
    """Dashboard and webhook protection."""

    webhook_token_env: str = "SRE_KIT_WEBHOOK_TOKEN"
    dashboard_token_env: str = "SRE_KIT_DASHBOARD_TOKEN"
    allowed_hosts: list[str] = Field(default_factory=list)
    max_body_bytes: int = Field(default=1_048_576, ge=1024)

    @field_validator("allowed_hosts")
    @classmethod
    def _exact_hosts(cls, v: list[str]) -> list[str]:
        from sre_kit.dashboards.security import allowed_host

        return [allowed_host(h) for h in v]

    def webhook_token(self) -> str | None:
        """Webhook bearer token from the environment."""
        return os.environ.get(self.webhook_token_env) or None

    def dashboard_token(self) -> str | None:
        """Dashboard login token from the environment."""
        return os.environ.get(self.dashboard_token_env) or None


class Config(_Model):
    """The whole configuration."""

    prometheus: PrometheusEndpoint = Field(default_factory=lambda: PrometheusEndpoint(token_env="SRE_KIT_PROMETHEUS_TOKEN"))
    argocd: Endpoint = Field(default_factory=lambda: Endpoint(token_env="SRE_KIT_ARGOCD_TOKEN"))
    grafana: Endpoint = Field(default_factory=lambda: Endpoint(token_env="SRE_KIT_GRAFANA_TOKEN"))
    loki: LokiEndpoint = Field(default_factory=lambda: LokiEndpoint(token_env="SRE_KIT_LOKI_TOKEN"))
    tempo: TempoEndpoint = Field(default_factory=lambda: TempoEndpoint(token_env="SRE_KIT_TEMPO_TOKEN"))
    #: GitHub API, used only to open a draft pull request for a Git revert you confirm
    github: Endpoint = Field(default_factory=lambda: Endpoint(url="https://api.github.com",
                                                              token_env="SRE_KIT_GITHUB_TOKEN"))
    signals: SignalSettings = Field(default_factory=SignalSettings)
    llm: LLMSettings = Field(default_factory=LLMSettings)
    alert_mapping: AlertMappingConfig = Field(default_factory=AlertMappingConfig)
    services: dict[str, ServiceConfig] = Field(default_factory=dict)
    execution: ExecutionConfig = Field(default_factory=ExecutionConfig)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    poll: PollConfig = Field(default_factory=PollConfig)
    server: ServerConfig = Field(default_factory=ServerConfig)
    verification: VerificationConfig = Field(default_factory=VerificationConfig)
    triage: TriageSettings = Field(default_factory=TriageSettings)
    learning: LearningSettings = Field(default_factory=LearningSettings)
    response: ResponseConfig = Field(default_factory=ResponseConfig)
    #: set at load time, never read from the file
    source_path: str | None = Field(default=None, exclude=True)

    def service(self, name: str) -> ServiceConfig | None:
        """Configuration for ``name``, if any."""
        return self.services.get(name)

    def namespace_for(self, service: str, fallback: str = "default") -> str:
        """Configured namespace for a service, else ``fallback``."""
        svc = self.services.get(service)
        return svc.namespace if svc else fallback

    def owner_of_app(self, app: str) -> str | None:
        """Service that lists ``app`` among its Argo CD apps."""
        return next((name for name, s in self.services.items() if app in s.argocd_apps), None)

    def owner_of_rollout(self, rollout: str, namespace: str) -> str | None:
        """Service that lists the Argo Rollout ``rollout`` in ``namespace``."""
        return next(
            (n for n, s in self.services.items() if rollout in s.rollouts and s.namespace == namespace), None
        )

    def owner_of_deployment(self, deployment: str, namespace: str) -> str | None:
        """Service that lists ``deployment`` in ``namespace``."""
        return next(
            (n for n, s in self.services.items() if deployment in s.deployments and s.namespace == namespace), None
        )


_ENV_OVERRIDES = {
    "SRE_KIT_PROMETHEUS_URL": ("prometheus", "url"),
    "SRE_KIT_ARGOCD_URL": ("argocd", "url"),
    "SRE_KIT_GRAFANA_URL": ("grafana", "url"),
    "SRE_KIT_LOKI_URL": ("loki", "url"),
    "SRE_KIT_TEMPO_URL": ("tempo", "url"),
    "SRE_KIT_LLM_BASE_URL": ("llm", "base_url"),
    "SRE_KIT_LLM_MODEL": ("llm", "model"),
    "SRE_KIT_LLM_TIMEOUT": ("llm", "timeout_seconds"),
}


def _apply_env(data: dict[str, Any]) -> dict[str, Any]:
    for var, (section, key) in _ENV_OVERRIDES.items():
        value = os.environ.get(var)
        if value:
            data.setdefault(section, {})[key] = value
    if os.environ.get("SRE_KIT_NO_LLM") == "1":
        data.setdefault("llm", {})["enabled"] = False
    return data


def config_path(explicit: str | Path | None = None) -> Path | None:
    """The config file to load, or None when there is none."""
    if explicit:
        return Path(explicit)
    env = os.environ.get("SRE_KIT_CONFIG")
    if env:
        return Path(env)
    default = Path("sre-kit.yaml")
    return default if default.is_file() else None


def parse_config(data: dict[str, Any], *, source: str | None = None, env: bool = True) -> Config:
    """Validate a config mapping, explaining problems in plain words."""
    if not isinstance(data, dict):
        raise ConfigError(f"{source or 'config'}: the top level must be a mapping of sections")
    try:
        cfg = Config.model_validate(_apply_env(data) if env else data)
    except ValidationError as exc:
        problems = []
        for err in exc.errors():
            where = ".".join(str(p) for p in err["loc"])
            if err["type"] == "extra_forbidden":
                hint = "unknown setting (typo? secrets must come from environment variables, not this file)"
                problems.append(f"{where}: {hint}")
            else:
                problems.append(f"{where}: {err['msg']}")
        raise ConfigError(f"{source or 'config'} is invalid:\n  " + "\n  ".join(problems)) from None
    cfg.source_path = source
    return cfg


def load_config(path: str | Path | None = None) -> Config:
    """Load the config file (if any) and apply environment overrides."""
    resolved = config_path(path)
    if resolved is None:
        return parse_config({})
    if not resolved.is_file():
        raise ConfigError(f"config file not found: {resolved}")
    try:
        data = yaml.safe_load(resolved.read_text()) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{resolved} is not valid YAML: {str(exc).splitlines()[0]}") from None
    return parse_config(data, source=str(resolved))
