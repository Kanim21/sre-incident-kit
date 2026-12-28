"""Stage 1: Alertmanager webhook parsing and burn-rate routing."""

from __future__ import annotations

import copy

from sre_kit.models import Severity
from sre_kit.stages.s1_detect import actionable, budget_consumed_pct, classify, parse_burn_rate, parse_webhook


def test_demo_alert_parses_as_page(demo_alert: dict) -> None:
    [inc] = parse_webhook(demo_alert)
    assert inc.service == "checkout"
    assert inc.namespace == "shop"
    assert inc.severity is Severity.PAGE
    assert inc.burn_rate == 14.4
    assert inc.id == "INC-20261117-1405-checkout"
    assert inc.started_at.isoformat() == "2026-11-17T14:05:00+00:00"


def test_burn_rate_sources() -> None:
    assert parse_burn_rate({"burn_rate": "6x"}, {}) == 6.0
    assert parse_burn_rate({"alertname": "ApiBurnRate14.4x"}, {}) == 14.4
    assert parse_burn_rate({}, {"summary": "burning at 6x over 6h"}) == 6.0
    assert parse_burn_rate({"long_window": "6h"}, {}) == 6.0
    assert parse_burn_rate({}, {}) is None
    # "NNx" in text counts only for alerts that identify as burn-rate alerts
    assert parse_burn_rate({"alertname": "HighLatency"}, {"summary": "p99 is 30x normal"}) is None


def test_classification_thresholds() -> None:
    # SRE Workbook defaults: page at 14.4x and 6x, ticket at 1x; the alert's own label wins
    assert classify(14.4, None) is Severity.PAGE
    assert classify(6.0, None) is Severity.PAGE
    assert classify(6.0, "ticket") is Severity.TICKET
    assert classify(2.0, None) is Severity.TICKET
    assert classify(0.5, None) is Severity.INFO
    assert classify(None, "critical") is Severity.PAGE


def test_resolved_alerts_are_not_firing_and_unlabeled_become_unmapped(demo_alert: dict) -> None:
    payload = copy.deepcopy(demo_alert)
    payload["commonLabels"] = {}
    payload["alerts"][0]["status"] = "resolved"
    extra = copy.deepcopy(demo_alert["alerts"][0])
    extra["labels"] = {"alertname": "NoService", "severity": "page"}
    extra["fingerprint"] = "abcdef0123456789"
    payload["alerts"].append(extra)
    [inc] = parse_webhook(payload)
    assert inc.unmapped and inc.service == "unmapped" and inc.id.endswith("-abcdef")


def test_ticket_alert_and_ordering(demo_alert: dict) -> None:
    payload = copy.deepcopy(demo_alert)
    ticket = copy.deepcopy(payload["alerts"][0])
    ticket["labels"].update(service="search", burn_rate="1", long_window="3d", short_window="6h")
    del ticket["labels"]["severity"]
    payload["commonLabels"] = {}
    payload["alerts"].insert(0, ticket)
    incidents = actionable(parse_webhook(payload))
    assert [i.severity for i in incidents] == [Severity.PAGE, Severity.TICKET]


def test_budget_math() -> None:
    # 14.4x for one hour burns 2% of a 30-day budget.
    assert round(budget_consumed_pct(14.4, 60), 3) == 2.0
