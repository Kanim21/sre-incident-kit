"""Stage 6 - Verify: the GameDay simulator.

Synthesizes failure scenarios (alert payload + change markers with decoys + metrics),
replays each through Stage 1 (webhook parse), Stage 2 (correlator) and Stage 3
(rollback plan, dry-run only), and asserts that the right culprit ranks #1 with the
right failure class and rollback command. Nothing touches a cluster.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sre_kit.adapters.changes import ChangeStore
from sre_kit.adapters.prometheus import FixtureMetricsSource
from sre_kit.llm import LLMClient
from sre_kit.models import (
    AUTH_ERRORS,
    BASELINE_ERR,
    CANARY_ERR,
    CPU_RATIO,
    EDGE_ERRORS,
    MEM_RATIO,
    RPS,
    ChangeEvent,
    ChangeKind,
    EvidenceBundle,
    FailureClass,
    MetricFrame,
    Severity,
)
from sre_kit.stages.s1_detect import actionable, parse_webhook
from sre_kit.stages.s2_triage import TriageConfig, triage
from sre_kit.stages.s3_mitigate import plan_rollback

T0 = datetime(2026, 11, 10, 9, 30, tzinfo=timezone.utc)  # alert time for every scenario


@dataclass
class Scenario:
    """A synthetic incident and its expected outcome."""

    key: str
    title: str
    service: str
    burn_rate: float
    changes: list[ChangeEvent]
    frame: MetricFrame
    expected_culprit: str
    expected_class: FailureClass
    expected_command: str
    expected_severity: Severity = Severity.PAGE

    def alert(self) -> dict[str, Any]:
        """Alertmanager webhook payload for this scenario."""
        return {
            "version": "4",
            "status": "firing",
            "receiver": "gameday",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": f"{self.service.title()}ErrorBudgetBurn",
                        "service": self.service,
                        "namespace": "shop",
                        "burn_rate": str(self.burn_rate),
                        "long_window": "1h" if self.burn_rate >= 14.4 else "6h",
                    },
                    "annotations": {"summary": f"GameDay: {self.title}"},
                    "startsAt": T0.isoformat(),
                }
            ],
        }


@dataclass
class ScenarioResult:
    """Outcome of replaying one scenario."""

    scenario: Scenario
    s1_ok: bool
    s2_ok: bool
    s3_ok: bool
    ranked_first: str | None
    failure_class: FailureClass | None
    command: str | None
    bundle: EvidenceBundle | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        """All three stages behaved as expected."""
        return self.s1_ok and self.s2_ok and self.s3_ok


def synth_frame(
    service: str,
    *,
    seed: int,
    onset_min_before_alert: int = 8,
    after: dict[str, float] | None = None,
) -> MetricFrame:
    """Build 60 one-minute samples (T0-45m .. T0+15m) with a step change at onset.

    Healthy defaults: 100 rps, ~0.2 rps of 401/403 and 502/503, CPU 40%, memory 55%,
    canary and stable error ratios ~0.3%. ``after`` overrides values from onset on.
    """
    rng = random.Random(seed)
    start = T0 - timedelta(minutes=45)
    onset = T0 - timedelta(minutes=onset_min_before_alert)
    healthy = {RPS: 100.0, AUTH_ERRORS: 0.2, EDGE_ERRORS: 0.2, CPU_RATIO: 0.40, MEM_RATIO: 0.55,
               CANARY_ERR: 0.003, BASELINE_ERR: 0.003}
    series: dict[str, list[float | None]] = {k: [] for k in healthy}
    for i in range(60):
        ts = start + timedelta(minutes=i)
        values = {**healthy, **(after or {})} if ts >= onset else healthy
        for name, v in values.items():
            jitter = 0.01 if name in (CPU_RATIO, MEM_RATIO) else 0.04 * v
            series[name].append(round(max(0.0, v + rng.uniform(-jitter, jitter)), 4))
    return MetricFrame(service=service, start=start, step_seconds=60, series=series)


def _change(cid: str, minutes: float, source: str, service: str, kind: ChangeKind, diff: str,
            rollback: str | None = None, **metadata: str) -> ChangeEvent:
    return ChangeEvent(id=cid, timestamp=T0 - timedelta(minutes=minutes), source=source, service=service,
                       kind=kind, diff_summary=diff, rollback_command=rollback, metadata=metadata)


def scenarios() -> list[Scenario]:
    """The built-in GameDay scenarios. Each includes decoys closer in time than the culprit."""
    return [
        Scenario(
            key="auth-401-secret-rotation",
            title="401 spike after secret rotation",
            service="checkout",
            burn_rate=14.4,
            changes=[
                _change("gd-auth-secret", 11, "argocd", "checkout", ChangeKind.SECRET,
                        "ExternalSecret checkout-db-credentials rotated (vault v12 -> v13)",
                        app="checkout-secrets", namespace="shop", previous_history_id="88"),
                _change("gd-auth-deploy", 3, "argocd", "checkout", ChangeKind.DEPLOY,
                        "image checkout:v3.0.4 -> v3.0.5", app="checkout", namespace="shop", previous_history_id="120"),
                _change("gd-auth-flag", 6, "feature_flag", "checkout", ChangeKind.FEATURE_FLAG, "flag fast-cart 0% -> 25%"),
            ],
            frame=synth_frame("checkout", seed=1, after={AUTH_ERRORS: 22.0}),
            expected_culprit="gd-auth-secret",
            expected_class=FailureClass.AUTH,
            expected_command="argocd app rollback checkout-secrets 88",
        ),
        Scenario(
            key="edge-502-ingress-timeout",
            title="502 spike after ingress timeout change",
            service="storefront",
            burn_rate=14.4,
            changes=[
                _change("gd-edge-ingress", 14, "argocd", "storefront", ChangeKind.INGRESS,
                        "nginx proxy-read-timeout 60s -> 5s on storefront ingress",
                        app="storefront-ingress", namespace="shop", previous_history_id="17"),
                _change("gd-edge-secret", 4, "argocd", "storefront", ChangeKind.SECRET,
                        "ExternalSecret storefront-session-key rotated", app="storefront-secrets",
                        namespace="shop", previous_history_id="5"),
                _change("gd-edge-tf", 2, "terraform", "payments", ChangeKind.TERRAFORM,
                        "aws_rds_cluster.payments backup window changed"),
            ],
            frame=synth_frame("storefront", seed=2, after={EDGE_ERRORS: 15.0}),
            expected_culprit="gd-edge-ingress",
            expected_class=FailureClass.EDGE,
            expected_command="argocd app rollback storefront-ingress 17",
        ),
        Scenario(
            key="saturation-memory-flatline",
            title="memory flatline at limit without traffic spike",
            service="catalog",
            burn_rate=6.0,
            expected_severity=Severity.TICKET,
            changes=[
                _change("gd-sat-deploy", 20, "kubectl", "catalog", ChangeKind.DEPLOY,
                        "catalog:v2.9.0 raises in-process cache 256Mi -> 1Gi",
                        deployment="catalog", namespace="shop", previous_revision="13"),
                _change("gd-sat-flag", 5, "feature_flag", "catalog", ChangeKind.FEATURE_FLAG, "flag new-sort 0% -> 50%"),
                _change("gd-sat-secret", 9, "argocd", "catalog", ChangeKind.SECRET, "rotate catalog search api key",
                        app="catalog-secrets", namespace="shop", previous_history_id="3"),
            ],
            frame=synth_frame("catalog", seed=3, onset_min_before_alert=6, after={MEM_RATIO: 0.985}),
            expected_culprit="gd-sat-deploy",
            expected_class=FailureClass.SATURATION,
            expected_command="kubectl rollout undo deployment/catalog -n shop --to-revision=13",
        ),
        Scenario(
            key="canary-regression",
            title="canary error regression vs stable",
            service="search",
            burn_rate=14.4,
            changes=[
                _change("gd-canary-rollout", 7, "argocd", "search", ChangeKind.DEPLOY,
                        "Argo Rollout search canary v4.1.0 at 20% weight",
                        rollback="kubectl argo rollouts abort search -n shop", app="search", namespace="shop"),
                _change("gd-canary-cfg", 3, "kubectl", "search", ChangeKind.CONFIG, "ConfigMap search-config: log level debug"),
            ],
            frame=synth_frame("search", seed=4, after={CANARY_ERR: 0.09, BASELINE_ERR: 0.004}),
            expected_culprit="gd-canary-rollout",
            expected_class=FailureClass.CANARY,
            expected_command="kubectl argo rollouts abort search -n shop",
        ),
    ]


def run_scenario(sc: Scenario, *, llm: LLMClient | None = None, cfg: TriageConfig | None = None) -> ScenarioResult:
    """Replay one scenario through Stages 1-3 (dry-run) and compare with expectations."""
    errors: list[str] = []
    incidents = actionable(parse_webhook(sc.alert()))
    s1_ok = len(incidents) == 1 and incidents[0].service == sc.service and incidents[0].severity is sc.expected_severity
    if not s1_ok:
        errors.append(f"S1: expected one {sc.expected_severity.value} incident for {sc.service}, got {incidents}")
    if not incidents:
        return ScenarioResult(sc, s1_ok, False, False, None, None, None, errors=errors)
    store = ChangeStore(":memory:")
    try:
        store.add(sc.changes)
        bundle = triage(incidents[0], FixtureMetricsSource(sc.frame), store, llm=llm, cfg=cfg)
    finally:
        store.close()
    top = bundle.top
    ranked_first = top.change.id if top else None
    failure_class = bundle.analysis.failure_class if bundle.analysis else None
    s2_ok = ranked_first == sc.expected_culprit and failure_class is sc.expected_class
    if not s2_ok:
        errors.append(f"S2: expected {sc.expected_culprit}/{sc.expected_class.value}, got {ranked_first}/{failure_class}")
    plan = plan_rollback(bundle, ranked_first)
    s3_ok = plan.command == sc.expected_command
    if not s3_ok:
        errors.append(f"S3: expected {sc.expected_command!r}, got {plan.command!r} ({plan.reason})")
    return ScenarioResult(sc, s1_ok, s2_ok, s3_ok, ranked_first, failure_class, plan.command, bundle, errors)


def run_gameday(selected: list[str] | None = None, *, llm: LLMClient | None = None) -> list[ScenarioResult]:
    """Run all (or the selected) scenarios."""
    chosen = [s for s in scenarios() if not selected or s.key in selected]
    if selected and len(chosen) != len(set(selected)):
        known = ", ".join(s.key for s in scenarios())
        raise ValueError(f"unknown scenario in {selected}; known: {known}")
    return [run_scenario(s, llm=llm) for s in chosen]
