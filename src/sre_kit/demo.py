"""Wiring for ``--demo`` mode: fixture metrics plus a freshly seeded SQLite change store."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sre_kit.adapters.changes import ChangeStore, load_changes_file
from sre_kit.adapters.prometheus import FixtureMetricsSource
from sre_kit.config import Config
from sre_kit.paths import fixtures_dir


def demo_alert() -> dict[str, Any]:
    """The demo Alertmanager webhook payload."""
    return json.loads((fixtures_dir() / "demo_alert.json").read_text())


def demo_metrics() -> FixtureMetricsSource:
    """The demo metrics source (checkout, 401 spike from 13:57Z)."""
    return FixtureMetricsSource.from_file(fixtures_dir() / "demo_metrics.json")


def demo_store(state: Path) -> ChangeStore:
    """A SQLite change store under ``state`` reset to the demo change events."""
    store = ChangeStore(state / "demo-changes.db")
    store.clear()
    store.add(load_changes_file(fixtures_dir() / "demo_changes.json"))
    return store


def demo_config() -> Config:
    """The demo configuration (services checkout/search/payments in namespace shop).

    Environment variables are deliberately not applied: demo mode never talks to a
    real Prometheus, Argo CD or LLM, whatever the shell has set.
    """
    import yaml

    from sre_kit.config import parse_config

    path = fixtures_dir() / "demo-config.yaml"
    config = parse_config(yaml.safe_load(path.read_text()), source=str(path), env=False)
    config.execution.enabled = False
    return config
