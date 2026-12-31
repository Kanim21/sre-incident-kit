"""Change-event collection and storage.

Collectors pull markers from Argo CD sync history, Grafana annotations (where Terraform
pipelines and feature-flag services commonly write), or JSON files. Everything lands
in one SQLite table so the correlator queries a single place.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

import httpx

from sre_kit.models import ChangeEvent, ChangeKind

_SCHEMA = """
CREATE TABLE IF NOT EXISTS change_events (
    id               TEXT PRIMARY KEY,
    ts               TEXT NOT NULL,      -- ISO-8601 UTC
    source           TEXT NOT NULL,
    service          TEXT NOT NULL,
    kind             TEXT NOT NULL,
    diff_summary     TEXT NOT NULL,
    rollback_command TEXT,
    metadata         TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_change_events_ts ON change_events (ts);
"""


def _iso(ts: datetime) -> str:
    # not strftime: Linux writes year 1 (Alertmanager's "no end time") as "1", not "0001"
    return ts.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


class ChangeStore:
    """SQLite-backed store of :class:`ChangeEvent` markers."""

    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        # dashboards read and write from worker threads; sqlite is built serialized (threadsafety 3)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.executescript(_SCHEMA)

    def close(self) -> None:
        """Close the database connection."""
        self.conn.close()

    def __enter__(self) -> ChangeStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def add(self, events: Iterable[ChangeEvent]) -> int:
        """Insert or replace events (keyed by id). Returns the number written."""
        rows = [
            (
                e.id,
                _iso(e.timestamp),
                e.source,
                e.service,
                e.kind.value,
                e.diff_summary,
                e.rollback_command,
                json.dumps(e.metadata, sort_keys=True),
            )
            for e in events
        ]
        with self.conn:
            self.conn.executemany(
                "INSERT OR REPLACE INTO change_events VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows
            )
        return len(rows)

    def clear(self) -> None:
        """Delete every stored event (used to reset demo state)."""
        with self.conn:
            self.conn.execute("DELETE FROM change_events")

    def between(self, start: datetime, end: datetime) -> list[ChangeEvent]:
        """Events with ``start <= timestamp <= end``, oldest first."""
        cur = self.conn.execute(
            "SELECT id, ts, source, service, kind, diff_summary, rollback_command, metadata "
            "FROM change_events WHERE ts >= ? AND ts <= ? ORDER BY ts",
            (_iso(start), _iso(end)),
        )
        return [
            ChangeEvent(
                id=row[0],
                timestamp=datetime.fromisoformat(row[1].replace("Z", "+00:00")),
                source=row[2],
                service=row[3],
                kind=ChangeKind(row[4]),
                diff_summary=row[5],
                rollback_command=row[6],
                metadata=json.loads(row[7]),
            )
            for row in cur.fetchall()
        ]

    def all(self) -> list[ChangeEvent]:
        """Every stored event, oldest first."""
        return self.between(datetime.min.replace(tzinfo=timezone.utc), datetime.max.replace(tzinfo=timezone.utc))


class ChangeCollector(Protocol):
    """Anything that can list change events in a time range."""

    def collect(self, since: datetime, until: datetime) -> list[ChangeEvent]:
        """Return events in ``[since, until]``."""
        ...


def load_changes_file(path: Path) -> list[ChangeEvent]:
    """Read a JSON list (or ``{"changes": [...]}``) of change events."""
    data = json.loads(path.read_text())
    items = data["changes"] if isinstance(data, dict) else data
    return [ChangeEvent.model_validate(item) for item in items]


class FileCollector:
    """Collects change events from a JSON file (Terraform/flag pipelines can emit these)."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def collect(self, since: datetime, until: datetime) -> list[ChangeEvent]:
        """Return events from the file inside the range."""
        return [e for e in load_changes_file(self.path) if since <= e.timestamp <= until]


class ArgoCDCollector:
    """Reads sync history from the Argo CD API (``GET /api/v1/applications/{name}``).

    Each history entry becomes a ``deploy`` event whose rollback command targets the
    previous history id, which is what ``argocd app rollback`` expects.
    """

    def __init__(
        self,
        base_url: str,
        apps: dict[str, str],
        *,
        token: str | None = None,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        """``apps`` maps Argo CD application name -> service name."""
        self.base_url = base_url.rstrip("/")
        self.apps = apps
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self.client = client or httpx.Client(timeout=timeout, headers=headers)

    def collect(self, since: datetime, until: datetime) -> list[ChangeEvent]:
        """Return sync-history entries inside the range, for every configured app."""
        events: list[ChangeEvent] = []
        for app_name, service in self.apps.items():
            resp = self.client.get(f"{self.base_url}/api/v1/applications/{app_name}")
            resp.raise_for_status()
            app = resp.json()
            history = sorted(app.get("status", {}).get("history", []) or [], key=lambda h: h["id"])
            annotations = app.get("metadata", {}).get("annotations", {}) or {}
            kind = ChangeKind(annotations.get("sre-kit/kind", ChangeKind.DEPLOY.value))
            namespace = app.get("spec", {}).get("destination", {}).get("namespace", "default")
            for prev, entry in zip([None, *history[:-1]], history):
                deployed_at = datetime.fromisoformat(entry["deployedAt"].replace("Z", "+00:00"))
                if not since <= deployed_at <= until:
                    continue
                revision = str(entry.get("revision", ""))
                events.append(
                    ChangeEvent(
                        id=f"argocd-{app_name}-{entry['id']}",
                        timestamp=deployed_at,
                        source="argocd",
                        service=service,
                        kind=kind,
                        diff_summary=f"Argo CD sync of {app_name} to revision {revision[:12]}",
                        rollback_command=(
                            f"argocd app rollback {app_name} {prev['id']}" if prev else None
                        ),
                        metadata={
                            "app": app_name,
                            "namespace": namespace,
                            "revision": revision,
                            "history_id": str(entry["id"]),
                            **({"previous_history_id": str(prev["id"])} if prev else {}),
                        },
                    )
                )
        return events


class GrafanaAnnotationsCollector:
    """Reads change markers from the Grafana Annotations API (``GET /api/annotations``).

    Expected tag convention: ``change`` plus ``service:<name>``, ``kind:<ChangeKind>``,
    ``source:<system>`` and optionally ``rollback:<command>`` (or a ``Rollback: ...``
    line in the annotation text).
    """

    def __init__(
        self,
        base_url: str,
        *,
        tags: tuple[str, ...] = ("change",),
        token: str | None = None,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.tags = tags
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self.client = client or httpx.Client(timeout=timeout, headers=headers)

    def collect(self, since: datetime, until: datetime) -> list[ChangeEvent]:
        """Return tagged annotations inside the range as change events."""
        params: list[tuple[str, str | int]] = [
            ("from", int(since.timestamp() * 1000)),
            ("to", int(until.timestamp() * 1000)),
            ("type", "annotation"),
            ("limit", 500),
        ]
        params += [("tags", t) for t in self.tags]
        resp = self.client.get(f"{self.base_url}/api/annotations", params=params)
        resp.raise_for_status()
        events: list[ChangeEvent] = []
        for ann in resp.json():
            tagmap = dict(t.split(":", 1) for t in ann.get("tags", []) if ":" in t)
            if "service" not in tagmap:
                continue
            text: str = ann.get("text", "")
            rollback = tagmap.get("rollback")
            summary_lines = []
            for line in text.splitlines():
                if line.lower().startswith("rollback:"):
                    rollback = rollback or line.split(":", 1)[1].strip()
                else:
                    summary_lines.append(line)
            try:
                kind = ChangeKind(tagmap.get("kind", "config"))
            except ValueError:
                kind = ChangeKind.CONFIG
            events.append(
                ChangeEvent(
                    id=f"grafana-{ann['id']}",
                    timestamp=datetime.fromtimestamp(ann["time"] / 1000, tz=timezone.utc),
                    source=tagmap.get("source", "grafana"),
                    service=tagmap["service"],
                    kind=kind,
                    diff_summary=" ".join(summary_lines).strip() or "(no description)",
                    rollback_command=rollback,
                    metadata={k: v for k, v in tagmap.items() if k not in {"service", "kind", "source", "rollback"}},
                )
            )
        return events


def sync(store: ChangeStore, collectors: Iterable[ChangeCollector], since: datetime, until: datetime) -> int:
    """Pull events from every collector into the store. Returns the count written."""
    return sum(store.add(c.collect(since, until)) for c in collectors)
