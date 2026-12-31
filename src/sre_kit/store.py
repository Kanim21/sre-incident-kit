"""Shared SQLite store: the one place the six tools exchange incidents.

Tables: incidents, alerts (keyed by Alertmanager fingerprint), evidence (immutable
triage bundles), timeline, mitigations, mitigation previews / approvals / runs /
recovery watches / draft PRs, postmortems (versioned), action
items, scans, suppressions, GameDay runs, signal readings, coverage proofs and an
append-only audit log.

Immutability is enforced in SQLite itself with triggers, so no code path (including
a future bug) can rewrite evidence or the audit log. Every tool opens its own
connection; WAL mode and a busy timeout let six processes share one file.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from sre_kit.models import Analysis, EvidenceBundle, Finding, Incident, MitigationAction, RuledOut, Severity, utcnow

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS incidents (
    id              TEXT PRIMARY KEY,
    service         TEXT NOT NULL,
    severity        TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'open',        -- open | acknowledged | resolved
    triage_status   TEXT NOT NULL DEFAULT 'pending',     -- pending | complete | incomplete
    triage_error    TEXT,
    alert_cleared   INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    acknowledged_at TEXT,
    acknowledged_by TEXT,
    resolved_at     TEXT,
    resolved_by     TEXT,
    lead            TEXT,
    next_update_at  TEXT,
    data            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_service ON incidents (service, status);
CREATE TABLE IF NOT EXISTS alerts (
    fingerprint   TEXT PRIMARY KEY,
    incident_id   TEXT NOT NULL REFERENCES incidents(id),
    alertname     TEXT NOT NULL,
    status        TEXT NOT NULL,
    starts_at     TEXT NOT NULL,
    ends_at       TEXT,
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    receive_count INTEGER NOT NULL DEFAULT 1,
    cleared_at    TEXT,
    labels        TEXT NOT NULL,
    annotations   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts (incident_id);
CREATE TABLE IF NOT EXISTS evidence (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    created_at  TEXT NOT NULL,
    verdict     TEXT NOT NULL,
    data        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_incident ON evidence (incident_id, id);
CREATE TRIGGER IF NOT EXISTS evidence_no_update BEFORE UPDATE ON evidence
BEGIN SELECT RAISE(ABORT, 'evidence is immutable'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON evidence
BEGIN SELECT RAISE(ABORT, 'evidence is immutable'); END;
CREATE TABLE IF NOT EXISTS explanations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id),
    created_at  TEXT NOT NULL,
    source      TEXT NOT NULL,
    data        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS timeline (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    ts          TEXT NOT NULL,
    kind        TEXT NOT NULL,
    text        TEXT NOT NULL,
    author      TEXT,
    hidden      INTEGER NOT NULL DEFAULT 0,
    corrected   TEXT,
    data        TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_timeline_incident ON timeline (incident_id, ts);
CREATE TABLE IF NOT EXISTS mitigations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    ts          TEXT NOT NULL,
    mode        TEXT NOT NULL,
    data        TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS mitigations_no_update BEFORE UPDATE ON mitigations
BEGIN SELECT RAISE(ABORT, 'mitigation log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS mitigations_no_delete BEFORE DELETE ON mitigations
BEGIN SELECT RAISE(ABORT, 'mitigation log is append-only'); END;
CREATE TABLE IF NOT EXISTS approvals (
    id          TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    option_key  TEXT NOT NULL,
    command     TEXT NOT NULL,
    target_hash TEXT NOT NULL,
    approver    TEXT NOT NULL,
    reason      TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    used_at     TEXT,
    void_reason TEXT
);
CREATE TABLE IF NOT EXISTS executions (
    lock_key    TEXT PRIMARY KEY,               -- one running execution per target
    approval_id TEXT NOT NULL,
    started_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS postmortems (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_key      TEXT NOT NULL,                 -- incident id, or 'manual-<n>'
    incident_id  TEXT,
    version      INTEGER NOT NULL,
    kind         TEXT NOT NULL,                 -- generated | edited
    title        TEXT NOT NULL,
    markdown     TEXT NOT NULL,
    review_state TEXT NOT NULL DEFAULT 'draft', -- draft | in review | approved
    author       TEXT,
    created_at   TEXT NOT NULL,
    UNIQUE (doc_key, version)
);
CREATE TRIGGER IF NOT EXISTS postmortems_no_update_text BEFORE UPDATE OF markdown, kind, version ON postmortems
BEGIN SELECT RAISE(ABORT, 'postmortem versions are immutable; save a new version'); END;
CREATE TABLE IF NOT EXISTS action_items (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_key     TEXT NOT NULL,
    title       TEXT NOT NULL,
    owner       TEXT,
    due         TEXT,
    status      TEXT NOT NULL DEFAULT 'open',   -- open | in progress | done
    check_rule  TEXT,                           -- guardrail rule id that prevents a repeat
    evidence    TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    target     TEXT NOT NULL,
    counts     TEXT NOT NULL,
    findings   TEXT NOT NULL,
    tools      TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS suppressions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,                  -- a finding's fingerprint (rule:file:resource:reason hash)
    rule_id    TEXT NOT NULL,
    reason     TEXT NOT NULL CHECK (length(trim(reason)) > 0),
    expires_at TEXT NOT NULL,
    created_by TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS gameday_runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    batch       TEXT NOT NULL,
    scenario    TEXT NOT NULL,
    category    TEXT NOT NULL,
    mode        TEXT NOT NULL,                  -- replay | lab | live
    passed      INTEGER NOT NULL,
    duration_ms REAL NOT NULL,
    data        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS practice_runs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              TEXT NOT NULL,
    target          TEXT NOT NULL,
    version         TEXT NOT NULL,
    fault           TEXT NOT NULL,                  -- revealed only after Triage answered
    blind           INTEGER NOT NULL,
    with_change     INTEGER,                        -- NULL when the target has no change variant
    detected_after_s REAL,                          -- NULL = not detected
    triage_said     TEXT NOT NULL,
    true_cause      TEXT NOT NULL,
    recovered       INTEGER,                        -- NULL = not checked
    passed          INTEGER NOT NULL,
    data            TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS signal_readings (
    grp         TEXT NOT NULL,
    check_name  TEXT NOT NULL,
    service     TEXT NOT NULL,
    ts          TEXT NOT NULL,
    state       TEXT NOT NULL,
    value       REAL,
    data        TEXT NOT NULL,
    PRIMARY KEY (grp, check_name, service, ts)
);
CREATE INDEX IF NOT EXISTS idx_readings_ts ON signal_readings (ts);
CREATE TABLE IF NOT EXISTS coverage_proofs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tool        TEXT NOT NULL,
    capability  TEXT NOT NULL,
    environment TEXT NOT NULL,                  -- live connection or lab context it was proven against
    proven_at   TEXT NOT NULL,
    detail      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    actor       TEXT,
    action      TEXT NOT NULL,
    incident_id TEXT,
    outcome     TEXT NOT NULL,
    detail      TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TABLE IF NOT EXISTS triage_inputs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    kind        TEXT NOT NULL,
    change_id   TEXT,
    stance      TEXT,
    text        TEXT NOT NULL,
    author      TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS triage_inputs_incident ON triage_inputs (incident_id, id);
CREATE TRIGGER IF NOT EXISTS triage_inputs_no_update BEFORE UPDATE ON triage_inputs
BEGIN SELECT RAISE(ABORT, 'triage inputs are append-only'); END;
CREATE TRIGGER IF NOT EXISTS triage_inputs_no_delete BEFORE DELETE ON triage_inputs
BEGIN SELECT RAISE(ABORT, 'triage inputs are append-only'); END;
CREATE TABLE IF NOT EXISTS imports (path TEXT PRIMARY KEY, imported_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mitigation_previews (
    id          TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    option_id   TEXT NOT NULL,
    command     TEXT NOT NULL,
    target_hash TEXT NOT NULL,
    data        TEXT NOT NULL,                  -- the Preview, plus the dry run once done
    created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mitigation_runs (
    id          TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    approval_id TEXT,
    option_id   TEXT NOT NULL,
    command     TEXT,
    state       TEXT NOT NULL,                  -- running | done | failed | simulated | manual
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    exit_code   INTEGER,
    output      TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS recovery_watches (
    id          TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    run_id      TEXT NOT NULL,
    option_id   TEXT NOT NULL,
    started_at  TEXT NOT NULL,
    until_at    TEXT NOT NULL,
    state       TEXT NOT NULL,                  -- watching | Recovered | Not recovered | Unknown
    detail      TEXT NOT NULL DEFAULT '',
    checked_at  TEXT
);
CREATE TABLE IF NOT EXISTS pr_drafts (
    id          TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    change_id   TEXT NOT NULL,
    repo        TEXT NOT NULL,
    base        TEXT NOT NULL,
    branch      TEXT NOT NULL,
    diff_hash   TEXT NOT NULL,
    data        TEXT NOT NULL,                  -- the prepared files and diff
    state       TEXT NOT NULL,                  -- prepared | opened | failed
    url         TEXT,
    created_at  TEXT NOT NULL,
    error       TEXT
);
CREATE TABLE IF NOT EXISTS learning_docs (       -- postmortems written by hand, with no incident
    doc_key     TEXT PRIMARY KEY,               -- manual-<n>
    title       TEXT NOT NULL,
    service     TEXT,
    created_by  TEXT,
    created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS learning_inputs (     -- what a person wrote for a postmortem; latest per field wins
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_key     TEXT NOT NULL,
    field       TEXT NOT NULL,
    value       TEXT NOT NULL,                  -- JSON
    author      TEXT,
    at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_learning_inputs ON learning_inputs (doc_key, field, id);
CREATE TRIGGER IF NOT EXISTS learning_inputs_no_update BEFORE UPDATE ON learning_inputs
BEGIN SELECT RAISE(ABORT, 'learning inputs are append-only'); END;
CREATE TRIGGER IF NOT EXISTS learning_inputs_no_delete BEFORE DELETE ON learning_inputs
BEGIN SELECT RAISE(ABORT, 'learning inputs are append-only'); END;
CREATE TABLE IF NOT EXISTS timeline_edits (      -- corrections and hides of merged timeline entries
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_key     TEXT NOT NULL,
    entry_key   TEXT NOT NULL,
    hidden      INTEGER,
    corrected   TEXT,
    author      TEXT,
    at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_timeline_edits ON timeline_edits (doc_key, entry_key, id);
CREATE TRIGGER IF NOT EXISTS timeline_edits_no_update BEFORE UPDATE ON timeline_edits
BEGIN SELECT RAISE(ABORT, 'timeline edits are append-only'); END;
CREATE TRIGGER IF NOT EXISTS suppressions_no_update BEFORE UPDATE ON suppressions
BEGIN SELECT RAISE(ABORT, 'suppressions are append-only; revoke instead'); END;
CREATE TRIGGER IF NOT EXISTS suppressions_no_delete BEFORE DELETE ON suppressions
BEGIN SELECT RAISE(ABORT, 'suppressions are append-only; revoke instead'); END;
CREATE TABLE IF NOT EXISTS suppression_revokes (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    suppression_id INTEGER NOT NULL UNIQUE REFERENCES suppressions(id),
    actor          TEXT,
    at             TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS lesson_links (        -- which check prevents a repeat of an action item; latest wins
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id  INTEGER NOT NULL REFERENCES action_items(id),
    rule       TEXT NOT NULL,                     -- a rule id, a change kind (change:<kind>), or '' for none
    actor      TEXT,
    at         TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS lesson_links_no_update BEFORE UPDATE ON lesson_links
BEGIN SELECT RAISE(ABORT, 'lesson links are append-only'); END;
CREATE TRIGGER IF NOT EXISTS lesson_links_no_delete BEFORE DELETE ON lesson_links
BEGIN SELECT RAISE(ABORT, 'lesson links are append-only'); END;
CREATE TABLE IF NOT EXISTS adr_drafts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_key     TEXT NOT NULL,
    number      INTEGER NOT NULL UNIQUE,
    title       TEXT NOT NULL,
    markdown    TEXT NOT NULL,
    author      TEXT,
    created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS verify_scenarios (     -- past incidents turned into repeatable replays (append-only)
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    key         TEXT NOT NULL UNIQUE,
    incident_id TEXT NOT NULL,
    title       TEXT NOT NULL,
    expected    TEXT,                           -- change id a person named as the cause, or NULL for "none"
    data        TEXT NOT NULL,                  -- alert payload, changes, metric frame, service config
    created_by  TEXT,
    created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS drills (               -- timed practice runs; the answer stays hidden until scored
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scenario    TEXT NOT NULL,
    person      TEXT NOT NULL,
    started_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS drill_answers (
    drill_id    INTEGER PRIMARY KEY,
    change_id   TEXT,                           -- NULL: "no change caused this"
    failure_class TEXT,
    diagnosis   TEXT NOT NULL,
    answered_at TEXT NOT NULL,
    score       TEXT NOT NULL                   -- JSON: culprit/class/time and the total
);
CREATE TRIGGER IF NOT EXISTS verify_scenarios_no_update BEFORE UPDATE ON verify_scenarios
BEGIN SELECT RAISE(ABORT, 'verify scenarios are append-only'); END;
CREATE TRIGGER IF NOT EXISTS verify_scenarios_no_delete BEFORE DELETE ON verify_scenarios
BEGIN SELECT RAISE(ABORT, 'verify scenarios are append-only'); END;
CREATE TRIGGER IF NOT EXISTS drill_answers_no_update BEFORE UPDATE ON drill_answers
BEGIN SELECT RAISE(ABORT, 'drill answers are append-only'); END;
CREATE TRIGGER IF NOT EXISTS drill_answers_no_delete BEFORE DELETE ON drill_answers
BEGIN SELECT RAISE(ABORT, 'drill answers are append-only'); END;
"""


def iso(ts: datetime | None) -> str | None:
    """UTC ISO-8601 with a Z suffix (sortable as text)."""
    if ts is None:
        return None
    # not strftime: Linux writes year 1 (Alertmanager's "no end time") as "1", not "0001"
    return ts.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def parse_ts(text: str | None) -> datetime | None:
    """Inverse of :func:`iso`."""
    if not text:
        return None
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


class IncidentRecord(BaseModel):
    """An incident row with its workflow state."""

    id: str
    incident: Incident
    status: str
    triage_status: str
    triage_error: str | None = None
    alert_cleared: bool = False
    created_at: datetime
    updated_at: datetime
    acknowledged_at: datetime | None = None
    acknowledged_by: str | None = None
    resolved_at: datetime | None = None
    resolved_by: str | None = None
    lead: str | None = None
    next_update_at: datetime | None = None

    @property
    def severity(self) -> Severity:
        """Current severity (label, burn rate or a person's change)."""
        return self.incident.severity

    @property
    def service(self) -> str:
        """Service name (``unmapped`` when no label matched)."""
        return self.incident.service


class AlertRecord(BaseModel):
    """One Alertmanager alert, deduplicated by fingerprint."""

    fingerprint: str
    incident_id: str
    alertname: str
    status: str
    starts_at: datetime
    ends_at: datetime | None = None
    first_seen: datetime
    last_seen: datetime
    receive_count: int
    cleared_at: datetime | None = None
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)


class VersionConflict(ValueError):
    """A newer postmortem version was saved since the one being edited."""


class TimelineEntry(BaseModel):
    """One timeline event."""

    id: int
    incident_id: str
    ts: datetime
    kind: str
    text: str
    author: str | None = None
    hidden: bool = False
    corrected: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)

    @property
    def display_text(self) -> str:
        """Corrected text if a person corrected it."""
        return self.corrected or self.text


class AuditEntry(BaseModel):
    """One append-only audit record."""

    id: int
    ts: datetime
    actor: str | None
    action: str
    incident_id: str | None
    outcome: str
    detail: dict[str, Any]


class IncidentStore:
    """Thread-safe access to the shared SQLite database."""

    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, check_same_thread=False, timeout=10, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            if self.path != ":memory:":
                self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA busy_timeout=10000")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.executescript(_SCHEMA)
            cols = {r[1] for r in self.conn.execute("PRAGMA table_info(approvals)")}
            if "preview_id" not in cols:  # the table predates Phase 6, when nothing wrote to it
                self.conn.execute("ALTER TABLE approvals ADD COLUMN preview_id TEXT")
            self.conn.execute("INSERT OR IGNORE INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))

    # -- plumbing -------------------------------------------------------------------------

    def close(self) -> None:
        """Close the connection."""
        with self.lock:
            self.conn.close()

    def __enter__(self) -> IncidentStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        """An IMMEDIATE transaction (serializes writers across processes)."""
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield self.conn
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            self.conn.execute("COMMIT")

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        """Run a read query."""
        with self.lock:
            return self.conn.execute(sql, params).fetchall()

    # -- incidents ------------------------------------------------------------------------

    def get_meta(self, key: str, default: Any = None) -> Any:
        """A small JSON value kept in the meta table (tracker state, demo switches)."""
        rows = self.query("SELECT value FROM meta WHERE key = ?", (key,))
        return json.loads(rows[0]["value"]) if rows else default

    def set_meta(self, key: str, value: Any) -> None:
        with self.tx() as db:
            db.execute("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                       (key, json.dumps(value, default=str)))

    def save_readings(self, results: list[Any], *, keep_hours: int = 24) -> None:
        """Store one poll's check results (for trends and the Detection history); prune old ones."""
        with self.tx() as db:
            for r in results:
                db.execute("INSERT OR REPLACE INTO signal_readings (grp, check_name, service, ts, state, value, data) "
                           "VALUES (?, ?, ?, ?, ?, ?, ?)",
                           (r.group, r.check, r.service, r.evaluated_at.isoformat(), r.state, r.value,
                            r.model_dump_json()))
            cutoff = (utcnow() - timedelta(hours=keep_hours)).isoformat()
            db.execute("DELETE FROM signal_readings WHERE ts < ?", (cutoff,))

    def latest_readings(self) -> list[dict[str, Any]]:
        """The newest stored result of every (group, check, service)."""
        rows = self.query(
            "SELECT r.data FROM signal_readings r JOIN (SELECT grp, check_name, service, max(ts) AS ts "
            "FROM signal_readings GROUP BY grp, check_name, service) m "
            "ON r.grp = m.grp AND r.check_name = m.check_name AND r.service = m.service AND r.ts = m.ts")
        return [json.loads(r["data"]) for r in rows]

    def _record(self, row: sqlite3.Row) -> IncidentRecord:
        return IncidentRecord(
            id=row["id"],
            incident=Incident.model_validate_json(row["data"]),
            status=row["status"],
            triage_status=row["triage_status"],
            triage_error=row["triage_error"],
            alert_cleared=bool(row["alert_cleared"]),
            created_at=parse_ts(row["created_at"]),
            updated_at=parse_ts(row["updated_at"]),
            acknowledged_at=parse_ts(row["acknowledged_at"]),
            acknowledged_by=row["acknowledged_by"],
            resolved_at=parse_ts(row["resolved_at"]),
            resolved_by=row["resolved_by"],
            lead=row["lead"],
            next_update_at=parse_ts(row["next_update_at"]),
        )

    def create_incident(self, incident: Incident, *, triage_status: str = "pending",
                        triage_error: str | None = None, at: datetime | None = None) -> IncidentRecord:
        """Insert a new incident (fails if the id exists)."""
        now = iso(at or utcnow())
        with self.tx() as c:
            c.execute(
                "INSERT INTO incidents (id, service, severity, triage_status, triage_error, created_at, updated_at, data)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (incident.id, incident.service, incident.severity.value, triage_status, triage_error, now, now,
                 incident.model_dump_json()),
            )
        return self.get_incident(incident.id)

    def get_incident(self, incident_id: str) -> IncidentRecord:
        """Load one incident; raises KeyError if missing."""
        rows = self.query("SELECT * FROM incidents WHERE id = ?", (incident_id,))
        if not rows:
            raise KeyError(incident_id)
        return self._record(rows[0])

    def find_incident(self, incident_id: str) -> IncidentRecord | None:
        """Load one incident or None."""
        try:
            return self.get_incident(incident_id)
        except KeyError:
            return None

    def list_incidents(self, *, status: str | None = None, service: str | None = None,
                       limit: int = 200) -> list[IncidentRecord]:
        """Incidents, newest first."""
        sql, params = "SELECT * FROM incidents WHERE 1=1", []
        if status == "active":
            sql += " AND status != 'resolved'"
        elif status:
            sql += " AND status = ?"
            params.append(status)
        if service:
            sql += " AND service = ?"
            params.append(service)
        sql += " ORDER BY created_at DESC, id DESC LIMIT ?"
        params.append(limit)
        return [self._record(r) for r in self.query(sql, tuple(params))]

    def open_incident_for(self, service: str) -> IncidentRecord | None:
        """The newest unresolved incident for ``service``."""
        rows = self.query(
            "SELECT * FROM incidents WHERE service = ? AND status != 'resolved' ORDER BY created_at DESC LIMIT 1",
            (service,),
        )
        return self._record(rows[0]) if rows else None

    def update_incident(self, incident_id: str, **fields: Any) -> IncidentRecord:
        """Update workflow columns (and ``incident`` data) on an incident."""
        allowed = {"status", "triage_status", "triage_error", "alert_cleared", "acknowledged_at", "acknowledged_by",
                   "resolved_at", "resolved_by", "lead", "next_update_at", "incident"}
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError(f"cannot update {sorted(unknown)}")
        sets, params = ["updated_at = ?"], [iso(utcnow())]
        for key, value in fields.items():
            if key == "incident":
                sets += ["data = ?", "severity = ?", "service = ?"]
                params += [value.model_dump_json(), value.severity.value, value.service]
                continue
            sets.append(f"{key} = ?")
            params.append(iso(value) if isinstance(value, datetime) else (int(value) if isinstance(value, bool) else value))
        params.append(incident_id)
        with self.tx() as c:
            cur = c.execute(f"UPDATE incidents SET {', '.join(sets)} WHERE id = ?", tuple(params))  # noqa: S608
            if cur.rowcount != 1:
                raise KeyError(incident_id)
        return self.get_incident(incident_id)

    # -- alerts ---------------------------------------------------------------------------

    def _alert(self, row: sqlite3.Row) -> AlertRecord:
        return AlertRecord(
            fingerprint=row["fingerprint"], incident_id=row["incident_id"], alertname=row["alertname"],
            status=row["status"], starts_at=parse_ts(row["starts_at"]), ends_at=parse_ts(row["ends_at"]),
            first_seen=parse_ts(row["first_seen"]), last_seen=parse_ts(row["last_seen"]),
            receive_count=row["receive_count"], cleared_at=parse_ts(row["cleared_at"]),
            labels=json.loads(row["labels"]), annotations=json.loads(row["annotations"]),
        )

    def get_alert(self, fingerprint: str) -> AlertRecord | None:
        """One alert by fingerprint."""
        rows = self.query("SELECT * FROM alerts WHERE fingerprint = ?", (fingerprint,))
        return self._alert(rows[0]) if rows else None

    def alerts(self, incident_id: str) -> list[AlertRecord]:
        """Alerts attached to an incident."""
        return [self._alert(r) for r in self.query(
            "SELECT * FROM alerts WHERE incident_id = ? ORDER BY first_seen", (incident_id,))]

    def add_alert(self, fingerprint: str, incident_id: str, *, alertname: str, status: str, starts_at: datetime,
                  ends_at: datetime | None, labels: dict[str, str], annotations: dict[str, str]) -> None:
        """Attach a newly seen alert to an incident."""
        now = iso(utcnow())
        with self.tx() as c:
            c.execute(
                "INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, NULL, ?, ?)",
                (fingerprint, incident_id, alertname, status, iso(starts_at), iso(ends_at), now, now,
                 json.dumps(labels, sort_keys=True), json.dumps(annotations, sort_keys=True)),
            )

    def touch_alert(self, fingerprint: str, *, status: str, ends_at: datetime | None,
                    labels: dict[str, str], annotations: dict[str, str], cleared: bool) -> AlertRecord:
        """Record a repeat delivery: bump the counter, refresh labels, set or clear ``cleared_at``."""
        now = iso(utcnow())
        with self.tx() as c:
            c.execute(
                "UPDATE alerts SET status = ?, ends_at = ?, last_seen = ?, receive_count = receive_count + 1,"
                " labels = ?, annotations = ?,"
                " cleared_at = CASE WHEN ? THEN COALESCE(cleared_at, ?) ELSE NULL END WHERE fingerprint = ?",
                (status, iso(ends_at), now, json.dumps(labels, sort_keys=True), json.dumps(annotations, sort_keys=True),
                 int(cleared), now, fingerprint),
            )
        alert = self.get_alert(fingerprint)
        assert alert is not None
        return alert

    # -- evidence -------------------------------------------------------------------------

    def save_evidence(self, bundle: EvidenceBundle) -> EvidenceBundle:
        """Append a new immutable evidence bundle; returns it with ``evidence_id`` set."""
        data = bundle.model_copy(update={"evidence_id": None, "mitigations": []}).model_dump_json()
        with self.tx() as c:
            cur = c.execute(
                "INSERT INTO evidence (incident_id, created_at, verdict, data) VALUES (?, ?, ?, ?)",
                (bundle.incident.id, iso(bundle.generated_at), bundle.verdict, data),
            )
        return bundle.model_copy(update={"evidence_id": int(cur.lastrowid)})

    def _bundle(self, row: sqlite3.Row) -> EvidenceBundle:
        bundle = EvidenceBundle.model_validate_json(row["data"]).model_copy(update={"evidence_id": row["id"]})
        explained = self.query("SELECT data FROM explanations WHERE evidence_id = ? ORDER BY id DESC LIMIT 1", (row["id"],))
        if explained:
            bundle.analysis = Analysis.model_validate_json(explained[0]["data"])
        return bundle

    def save_explanation(self, evidence_id: int, analysis: Analysis) -> None:
        """Attach a (later) explanation to saved evidence. The evidence itself is never changed."""
        with self.tx() as c:
            c.execute("INSERT INTO explanations (evidence_id, created_at, source, data) VALUES (?, ?, ?, ?)",
                      (evidence_id, iso(utcnow()), analysis.source, analysis.model_dump_json()))

    def latest_evidence(self, incident_id: str) -> EvidenceBundle | None:
        """Newest evidence bundle for an incident, with its mitigation log attached."""
        rows = self.query("SELECT * FROM evidence WHERE incident_id = ? ORDER BY id DESC LIMIT 1", (incident_id,))
        if not rows:
            return None
        bundle = self._bundle(rows[0])
        bundle.mitigations = self.mitigations(incident_id)
        return bundle

    def evidence(self, evidence_id: int) -> EvidenceBundle | None:
        """One evidence bundle by id."""
        rows = self.query("SELECT * FROM evidence WHERE id = ?", (evidence_id,))
        return self._bundle(rows[0]) if rows else None

    def evidence_history(self, incident_id: str) -> list[EvidenceBundle]:
        """All evidence bundles for an incident, oldest first."""
        return [self._bundle(r) for r in self.query(
            "SELECT * FROM evidence WHERE incident_id = ? ORDER BY id", (incident_id,))]

    # -- timeline -------------------------------------------------------------------------

    def add_timeline(self, incident_id: str, kind: str, text: str, *, ts: datetime | None = None,
                     author: str | None = None, data: dict[str, Any] | None = None) -> int:
        """Append a timeline entry."""
        with self.tx() as c:
            cur = c.execute(
                "INSERT INTO timeline (incident_id, ts, kind, text, author, data) VALUES (?, ?, ?, ?, ?, ?)",
                (incident_id, iso(ts or utcnow()), kind, text, author, json.dumps(data or {}, default=str)),
            )
            return int(cur.lastrowid)

    def timeline(self, incident_id: str, *, include_hidden: bool = True) -> list[TimelineEntry]:
        """Timeline for one incident, oldest first."""
        sql = "SELECT * FROM timeline WHERE incident_id = ?" + ("" if include_hidden else " AND hidden = 0")
        return [
            TimelineEntry(id=r["id"], incident_id=r["incident_id"], ts=parse_ts(r["ts"]), kind=r["kind"], text=r["text"],
                          author=r["author"], hidden=bool(r["hidden"]), corrected=r["corrected"],
                          data=json.loads(r["data"]))
            for r in self.query(sql + " ORDER BY ts, id", (incident_id,))
        ]

    def edit_timeline(self, entry_id: int, *, hidden: bool | None = None, corrected: str | None = None) -> None:
        """Hide or correct an entry; the original text is always kept."""
        with self.tx() as c:
            if hidden is not None:
                c.execute("UPDATE timeline SET hidden = ? WHERE id = ?", (int(hidden), entry_id))
            if corrected is not None:
                c.execute("UPDATE timeline SET corrected = ? WHERE id = ?", (corrected or None, entry_id))

    # -- mitigations ----------------------------------------------------------------------

    def add_mitigation(self, incident_id: str, action: MitigationAction) -> None:
        """Append a mitigation record (append-only)."""
        with self.tx() as c:
            c.execute("INSERT INTO mitigations (incident_id, ts, mode, data) VALUES (?, ?, ?, ?)",
                      (incident_id, iso(action.timestamp), action.mode, action.model_dump_json()))

    def mitigations(self, incident_id: str) -> list[MitigationAction]:
        """Mitigation log, oldest first."""
        return [MitigationAction.model_validate_json(r["data"]) for r in self.query(
            "SELECT data FROM mitigations WHERE incident_id = ? ORDER BY id", (incident_id,))]

    # -- audit ----------------------------------------------------------------------------

    def audit(self, action: str, outcome: str, *, actor: str | None = None, incident_id: str | None = None,
              **detail: Any) -> None:
        """Append to the audit log (it can never be edited or deleted)."""
        with self.tx() as c:
            c.execute("INSERT INTO audit_log (ts, actor, action, incident_id, outcome, detail) VALUES (?, ?, ?, ?, ?, ?)",
                      (iso(utcnow()), actor, action, incident_id, outcome, json.dumps(detail, default=str)))

    def audit_entries(self, incident_id: str | None = None, limit: int = 500) -> list[AuditEntry]:
        """Audit records, newest first."""
        sql, params = "SELECT * FROM audit_log", ()
        if incident_id:
            sql, params = sql + " WHERE incident_id = ?", (incident_id,)
        return [
            AuditEntry(id=r["id"], ts=parse_ts(r["ts"]), actor=r["actor"], action=r["action"],
                       incident_id=r["incident_id"], outcome=r["outcome"], detail=json.loads(r["detail"]))
            for r in self.query(sql + " ORDER BY id DESC LIMIT ?", (*params, limit))
        ]

    # -- postmortems ----------------------------------------------------------------------

    def save_postmortem(self, doc_key: str, markdown: str, *, title: str, incident_id: str | None = None,
                        kind: str = "generated", author: str | None = None, expect_version: int | None = None) -> int:
        """Save a new postmortem version (versions are immutable); returns the version number.

        With ``expect_version``, the save is refused (VersionConflict) unless that is still the latest
        version, so an edit made in another tab is never silently buried."""
        if kind not in ("generated", "edited"):
            raise ValueError("kind must be generated or edited")
        with self.tx() as c:
            row = c.execute("SELECT coalesce(max(version), 0) AS v FROM postmortems WHERE doc_key = ?",
                            (doc_key,)).fetchone()
            if expect_version is not None and int(row["v"]) != expect_version:
                raise VersionConflict(f"version {row['v']} was saved since you opened version {expect_version}")
            version = int(row["v"]) + 1
            c.execute("INSERT INTO postmortems (doc_key, incident_id, version, kind, title, markdown, author, created_at) "
                      "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                      (doc_key, incident_id, version, kind, title, markdown, author, iso(utcnow())))
        return version

    def postmortem_versions(self, doc_key: str) -> list[dict[str, Any]]:
        """Every saved version of one postmortem, oldest first."""
        return [dict(r) for r in self.query("SELECT * FROM postmortems WHERE doc_key = ? ORDER BY version", (doc_key,))]

    def postmortems(self) -> list[dict[str, Any]]:
        """The latest version of every postmortem, newest first."""
        return [dict(r) for r in self.query(
            "SELECT p.* FROM postmortems p JOIN (SELECT doc_key, max(version) AS v FROM postmortems GROUP BY doc_key) m "
            "ON p.doc_key = m.doc_key AND p.version = m.v ORDER BY p.created_at DESC")]

    def set_review_state(self, doc_key: str, version: int, state: str) -> None:
        """Move a version through draft -> in review -> approved."""
        if state not in ("draft", "in review", "approved"):
            raise ValueError("review state must be draft, in review or approved")
        with self.tx() as c:
            c.execute("UPDATE postmortems SET review_state = ? WHERE doc_key = ? AND version = ?", (state, doc_key, version))

    # -- scans and GameDay runs -----------------------------------------------------------

    def save_scan(self, target: str, findings: list[dict[str, Any]], *, tools: dict[str, str] | None = None) -> int:
        """Record one guardrail scan; returns its id."""
        counts: dict[str, int] = {}
        for f in findings:
            counts[str(f.get("level", "unknown"))] = counts.get(str(f.get("level", "unknown")), 0) + 1
        with self.tx() as c:
            cur = c.execute("INSERT INTO scans (ts, target, counts, findings, tools) VALUES (?, ?, ?, ?, ?)",
                            (iso(utcnow()), target, json.dumps(counts), json.dumps(findings, default=str),
                             json.dumps(tools or {})))
            return int(cur.lastrowid or 0)

    def scans(self, limit: int = 50) -> list[dict[str, Any]]:
        """Recent scans, newest first (findings decoded)."""
        out = []
        for r in self.query("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)):
            d = dict(r)
            d["counts"], d["findings"], d["tools"] = json.loads(d["counts"]), json.loads(d["findings"]), json.loads(d["tools"])
            out.append(d)
        return out

    def last_scan(self, target: str, *, before_id: int | None = None) -> dict[str, Any] | None:
        """The newest scan of ``target`` (older than scan ``before_id`` when given)."""
        sql, params = "SELECT * FROM scans WHERE target = ?", (target,)
        if before_id is not None:
            sql, params = sql + " AND id < ?", (target, before_id)
        rows = self.query(sql + " ORDER BY id DESC LIMIT 1", params)
        if not rows:
            return None
        d = dict(rows[0])
        d["counts"], d["findings"], d["tools"] = json.loads(d["counts"]), json.loads(d["findings"]), json.loads(d["tools"])
        return d

    def add_suppression(self, fingerprint: str, rule_id: str, reason: str, expires_at: datetime, *,
                        created_by: str | None) -> int:
        """Suppress one finding until ``expires_at``. The reason is required."""
        if not reason.strip():
            raise ValueError("a suppression needs a reason")
        with self.tx() as c:
            cur = c.execute("INSERT INTO suppressions (fingerprint, rule_id, reason, expires_at, created_by, created_at) "
                            "VALUES (?, ?, ?, ?, ?, ?)",
                            (fingerprint, rule_id, reason.strip(), iso(expires_at), created_by, iso(utcnow())))
            return int(cur.lastrowid or 0)

    def revoke_suppression(self, suppression_id: int, *, actor: str | None) -> bool:
        """End a suppression early. False if it doesn't exist or was already revoked."""
        with self.tx() as c:
            if not c.execute("SELECT 1 FROM suppressions WHERE id = ?", (suppression_id,)).fetchone():
                return False
            if c.execute("SELECT 1 FROM suppression_revokes WHERE suppression_id = ?", (suppression_id,)).fetchone():
                return False
            c.execute("INSERT INTO suppression_revokes (suppression_id, actor, at) VALUES (?, ?, ?)",
                      (suppression_id, actor, iso(utcnow())))
            return True

    def suppressions(self) -> list[dict[str, Any]]:
        """Every suppression, oldest first, with ``revoked_at``/``revoked_by`` when revoked."""
        rows = self.query("SELECT s.*, r.at AS revoked_at, r.actor AS revoked_by FROM suppressions s "
                          "LEFT JOIN suppression_revokes r ON r.suppression_id = s.id ORDER BY s.id")
        return [dict(r) for r in rows]

    def link_lesson(self, action_id: int, rule: str, *, actor: str | None) -> None:
        """Record which check prevents a repeat of action item ``action_id`` ('' clears the link)."""
        with self.tx() as c:
            if not c.execute("SELECT 1 FROM action_items WHERE id = ?", (action_id,)).fetchone():
                raise KeyError(f"no action item {action_id}")
            c.execute("INSERT INTO lesson_links (action_id, rule, actor, at) VALUES (?, ?, ?, ?)",
                      (action_id, rule, actor, iso(utcnow())))

    def lesson_links(self) -> dict[int, dict[str, Any]]:
        """The latest link of each action item: {action_id: {rule, actor, at}}."""
        out: dict[int, dict[str, Any]] = {}
        for r in self.query("SELECT * FROM lesson_links ORDER BY id"):
            out[int(r["action_id"])] = {"rule": r["rule"], "actor": r["actor"], "at": r["at"]}
        return out

    def save_gameday_run(self, batch: str, scenario: str, *, category: str, mode: str, passed: bool,
                         duration_ms: float, data: dict[str, Any]) -> None:
        """Record one scenario result. ``mode`` is replay (synthetic data), lab (the kind cluster) or live."""
        if mode not in ("replay", "lab", "live"):
            raise ValueError("mode must be replay, lab or live")
        with self.tx() as c:
            c.execute("INSERT INTO gameday_runs (ts, batch, scenario, category, mode, passed, duration_ms, data) "
                      "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                      (iso(utcnow()), batch, scenario, category, mode, int(passed), duration_ms,
                       json.dumps(data, default=str)))

    def save_practice_run(self, *, target: str, version: str, fault: str, blind: bool, with_change: bool | None,
                          detected_after_s: float | None, triage_said: str, true_cause: str,
                          recovered: bool | None, passed: bool, data: dict[str, Any]) -> int:
        """Record one practice run (append-only). Misses are kept exactly like passes."""
        with self.tx() as c:
            cur = c.execute(
                "INSERT INTO practice_runs (ts, target, version, fault, blind, with_change, detected_after_s, "
                "triage_said, true_cause, recovered, passed, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (iso(utcnow()), target, version, fault, int(blind), None if with_change is None else int(with_change),
                 detected_after_s, triage_said, true_cause, None if recovered is None else int(recovered),
                 int(passed), json.dumps(data, default=str)))
            return int(cur.lastrowid or 0)

    def practice_runs(self, limit: int = 500) -> list[dict[str, Any]]:
        """Practice runs, newest first."""
        out = []
        for r in self.query("SELECT * FROM practice_runs ORDER BY id DESC LIMIT ?", (limit,)):
            d = dict(r)
            d["blind"], d["passed"] = bool(d["blind"]), bool(d["passed"])
            for k in ("with_change", "recovered"):
                d[k] = None if d[k] is None else bool(d[k])
            d["data"] = json.loads(d["data"])
            out.append(d)
        return out

    def gameday_runs(self, limit: int = 200) -> list[dict[str, Any]]:
        """Recent scenario results, newest first."""
        out = []
        for r in self.query("SELECT * FROM gameday_runs ORDER BY id DESC LIMIT ?", (limit,)):
            d = dict(r)
            d["passed"], d["data"] = bool(d["passed"]), json.loads(d["data"])
            out.append(d)
        return out

    # -- verification: past-incident scenarios and drills (append-only) ------------------------

    def add_verify_scenario(self, key: str, incident_id: str, *, title: str, expected: str | None,
                            data: dict[str, Any], created_by: str | None) -> int:
        """Save a past incident as a repeatable scenario. A key is used once; nothing is overwritten."""
        with self.tx() as c:
            if c.execute("SELECT 1 FROM verify_scenarios WHERE key = ?", (key,)).fetchone():
                raise ValueError(f"scenario {key!r} already exists")
            cur = c.execute("INSERT INTO verify_scenarios (key, incident_id, title, expected, data, created_by, "
                            "created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (key, incident_id, title, expected, json.dumps(data, default=str), created_by,
                             iso(utcnow())))
            return int(cur.lastrowid or 0)

    def verify_scenarios(self) -> list[dict[str, Any]]:
        """Every saved past-incident scenario, oldest first."""
        out = []
        for r in self.query("SELECT * FROM verify_scenarios ORDER BY id"):
            d = dict(r)
            d["data"] = json.loads(d["data"])
            out.append(d)
        return out

    def start_drill(self, scenario: str, person: str, *, at: datetime | None = None) -> int:
        with self.tx() as c:
            cur = c.execute("INSERT INTO drills (scenario, person, started_at) VALUES (?, ?, ?)",
                            (scenario, person, iso(at or utcnow())))
            return int(cur.lastrowid or 0)

    def answer_drill(self, drill_id: int, *, change_id: str | None, failure_class: str | None, diagnosis: str,
                     score: dict[str, Any], at: datetime | None = None) -> None:
        """Record a drill's diagnosis once. A second answer is refused."""
        with self.tx() as c:
            if not c.execute("SELECT 1 FROM drills WHERE id = ?", (drill_id,)).fetchone():
                raise KeyError(f"no drill {drill_id}")
            if c.execute("SELECT 1 FROM drill_answers WHERE drill_id = ?", (drill_id,)).fetchone():
                raise ValueError("this drill was already answered")
            c.execute("INSERT INTO drill_answers (drill_id, change_id, failure_class, diagnosis, answered_at, score) "
                      "VALUES (?, ?, ?, ?, ?, ?)",
                      (drill_id, change_id, failure_class, diagnosis, iso(at or utcnow()), json.dumps(score)))

    def drills(self, limit: int = 100) -> list[dict[str, Any]]:
        """Drills, newest first, with the answer and score once answered."""
        out = []
        for r in self.query("SELECT d.*, a.change_id, a.failure_class, a.diagnosis, a.answered_at, a.score "
                            "FROM drills d LEFT JOIN drill_answers a ON a.drill_id = d.id ORDER BY d.id DESC LIMIT ?",
                            (limit,)):
            d = dict(r)
            d["score"] = json.loads(d["score"]) if d["score"] else None
            out.append(d)
        return out

    # -- legacy import --------------------------------------------------------------------

    # -- triage inputs (rule-outs and findings, append-only) --------------------------------

    def add_triage_input(self, incident_id: str, kind: str, *, text: str, author: str, change_id: str | None = None,
                         stance: str | None = None, at: datetime | None = None) -> int:
        """Append a rule-out, a restore (undo of a rule-out) or a finding."""
        if kind not in ("rule_out", "restore", "finding"):
            raise ValueError(f"unknown triage input {kind!r}")
        with self.tx() as c:
            cur = c.execute("INSERT INTO triage_inputs (incident_id, kind, change_id, stance, text, author, created_at)"
                            " VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (incident_id, kind, change_id, stance, text, author, iso(at or utcnow())))
            return int(cur.lastrowid or 0)

    def triage_inputs(self, incident_id: str) -> list[dict[str, Any]]:
        """Every rule-out, restore and finding for an incident, oldest first."""
        return [dict(r) | {"created_at": parse_ts(r["created_at"])} for r in self.query(
            "SELECT * FROM triage_inputs WHERE incident_id = ? ORDER BY id", (incident_id,))]

    def triage_state(self, incident_id: str) -> tuple[list[RuledOut], list[Finding]]:
        """Changes currently ruled out (a later restore undoes one) and the findings, from the inputs."""
        ruled: dict[str, RuledOut] = {}
        findings: list[Finding] = []
        for row in self.triage_inputs(incident_id):
            if row["kind"] == "rule_out" and row["change_id"]:
                ruled[row["change_id"]] = RuledOut(change_id=row["change_id"], reason=row["text"], by=row["author"],
                                                   at=row["created_at"])
            elif row["kind"] == "restore" and row["change_id"]:
                ruled.pop(row["change_id"], None)
            elif row["kind"] == "finding":
                findings.append(Finding(text=row["text"], stance=row["stance"] or "context", change_id=row["change_id"],
                                        by=row["author"], at=row["created_at"]))
        return list(ruled.values()), findings

    # -- mitigation: previews, approvals, locks, runs, recovery, draft PRs ---------------------

    def add_preview(self, preview_id: str, incident_id: str, *, option_id: str, command: str, target_hash: str,
                    data: dict[str, Any]) -> None:
        with self.tx() as c:
            c.execute("INSERT INTO mitigation_previews VALUES (?, ?, ?, ?, ?, ?, ?)",
                      (preview_id, incident_id, option_id, command, target_hash, json.dumps(data, default=str),
                       iso(utcnow())))

    def preview(self, preview_id: str) -> dict[str, Any] | None:
        rows = self.query("SELECT * FROM mitigation_previews WHERE id = ?", (preview_id,))
        return dict(rows[0]) | {"data": json.loads(rows[0]["data"])} if rows else None

    def set_preview_data(self, preview_id: str, data: dict[str, Any]) -> None:
        with self.tx() as c:
            c.execute("UPDATE mitigation_previews SET data = ? WHERE id = ?", (json.dumps(data, default=str), preview_id))

    def add_approval(self, approval_id: str, incident_id: str, *, preview_id: str, option_id: str, command: str,
                     target_hash: str, approver: str, reason: str, ttl_seconds: int) -> dict[str, Any]:
        now = utcnow()
        with self.tx() as c:
            c.execute("INSERT INTO approvals (id, incident_id, option_key, command, target_hash, approver, reason, "
                      "created_at, expires_at, preview_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                      (approval_id, incident_id, option_id, command, target_hash, approver, reason, iso(now),
                       iso(now + timedelta(seconds=ttl_seconds)), preview_id))
        return self.approval(approval_id)  # type: ignore[return-value]

    def approval(self, approval_id: str) -> dict[str, Any] | None:
        rows = self.query("SELECT * FROM approvals WHERE id = ?", (approval_id,))
        if not rows:
            return None
        r = dict(rows[0])
        for k in ("created_at", "expires_at", "used_at"):
            r[k] = parse_ts(r[k])
        return r

    def approvals(self, incident_id: str) -> list[dict[str, Any]]:
        return [self.approval(r["id"]) for r in self.query(  # type: ignore[misc]
            "SELECT id FROM approvals WHERE incident_id = ? ORDER BY created_at DESC", (incident_id,))]

    def use_approval(self, approval_id: str, *, now: datetime | None = None) -> bool:
        """Spend an approval: True exactly once, and only while it is unexpired and not void."""
        now = now or utcnow()
        with self.tx() as c:
            cur = c.execute("UPDATE approvals SET used_at = ? WHERE id = ? AND used_at IS NULL AND void_reason IS NULL "
                            "AND expires_at > ?", (iso(now), approval_id, iso(now)))
            return cur.rowcount == 1

    def void_approval(self, approval_id: str, reason: str) -> None:
        with self.tx() as c:
            c.execute("UPDATE approvals SET void_reason = ? WHERE id = ? AND void_reason IS NULL", (reason, approval_id))

    def take_lock(self, key: str, approval_id: str, *, stale_after: timedelta) -> bool:
        """One running execution per target (across tabs and processes). A lock older than ``stale_after`` is
        taken over: its process can't still be running the command."""
        now = utcnow()
        with self.tx() as c:
            c.execute("DELETE FROM executions WHERE lock_key = ? AND started_at < ?", (key, iso(now - stale_after)))
            cur = c.execute("INSERT OR IGNORE INTO executions VALUES (?, ?, ?)", (key, approval_id, iso(now)))
            return cur.rowcount == 1

    def release_lock(self, key: str, approval_id: str) -> None:
        with self.tx() as c:
            c.execute("DELETE FROM executions WHERE lock_key = ? AND approval_id = ?", (key, approval_id))

    def lock_holder(self, key: str) -> dict[str, Any] | None:
        rows = self.query("SELECT * FROM executions WHERE lock_key = ?", (key,))
        return dict(rows[0]) if rows else None

    def add_run(self, run_id: str, incident_id: str, *, option_id: str, command: str | None, state: str,
                approval_id: str | None = None) -> None:
        with self.tx() as c:
            c.execute("INSERT INTO mitigation_runs (id, incident_id, approval_id, option_id, command, state, started_at)"
                      " VALUES (?, ?, ?, ?, ?, ?, ?)",
                      (run_id, incident_id, approval_id, option_id, command, state, iso(utcnow())))

    def update_run(self, run_id: str, *, output: str | None = None, state: str | None = None,
                   exit_code: int | None = None, finished: bool = False) -> None:
        sets, params = [], []
        if output is not None:
            sets.append("output = ?")
            params.append(output[-20000:])
        if state is not None:
            sets.append("state = ?")
            params.append(state)
        if exit_code is not None:
            sets.append("exit_code = ?")
            params.append(exit_code)
        if finished:
            sets.append("finished_at = ?")
            params.append(iso(utcnow()))
        if sets:
            with self.tx() as c:
                c.execute(f"UPDATE mitigation_runs SET {', '.join(sets)} WHERE id = ?", (*params, run_id))

    def runs(self, incident_id: str) -> list[dict[str, Any]]:
        return [dict(r) | {"started_at": parse_ts(r["started_at"]), "finished_at": parse_ts(r["finished_at"])}
                for r in self.query("SELECT * FROM mitigation_runs WHERE incident_id = ? ORDER BY started_at DESC, "
                                    "rowid DESC", (incident_id,))]

    def add_watch(self, watch_id: str, incident_id: str, *, run_id: str, option_id: str, until: datetime) -> None:
        with self.tx() as c:
            c.execute("INSERT INTO recovery_watches (id, incident_id, run_id, option_id, started_at, until_at, state) "
                      "VALUES (?, ?, ?, ?, ?, ?, 'watching')",
                      (watch_id, incident_id, run_id, option_id, iso(utcnow()), iso(until)))

    def update_watch(self, watch_id: str, *, state: str, detail: str) -> None:
        with self.tx() as c:
            c.execute("UPDATE recovery_watches SET state = ?, detail = ?, checked_at = ? WHERE id = ?",
                      (state, detail[:4000], iso(utcnow()), watch_id))

    def watches(self, incident_id: str) -> list[dict[str, Any]]:
        return [dict(r) | {k: parse_ts(r[k]) for k in ("started_at", "until_at", "checked_at")}
                for r in self.query("SELECT * FROM recovery_watches WHERE incident_id = ? ORDER BY started_at DESC, "
                                    "rowid DESC", (incident_id,))]

    def add_pr_draft(self, draft_id: str, incident_id: str, *, change_id: str, repo: str, base: str, branch: str,
                     diff_hash: str, data: dict[str, Any]) -> None:
        with self.tx() as c:
            c.execute("INSERT INTO pr_drafts (id, incident_id, change_id, repo, base, branch, diff_hash, data, state, "
                      "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'prepared', ?)",
                      (draft_id, incident_id, change_id, repo, base, branch, diff_hash, json.dumps(data), iso(utcnow())))

    def pr_draft(self, draft_id: str) -> dict[str, Any] | None:
        rows = self.query("SELECT * FROM pr_drafts WHERE id = ?", (draft_id,))
        return dict(rows[0]) | {"data": json.loads(rows[0]["data"])} if rows else None

    def pr_drafts(self, incident_id: str) -> list[dict[str, Any]]:
        return [dict(r) | {"data": json.loads(r["data"])} for r in self.query(
            "SELECT * FROM pr_drafts WHERE incident_id = ? ORDER BY created_at DESC, rowid DESC", (incident_id,))]

    def claim_pr_draft(self, draft_id: str) -> bool:
        """Mark a prepared draft as being opened: True once only (two tabs can't open it twice)."""
        with self.tx() as c:
            return c.execute("UPDATE pr_drafts SET state = 'opening' WHERE id = ? AND state = 'prepared'",
                             (draft_id,)).rowcount == 1

    def finish_pr_draft(self, draft_id: str, *, url: str | None, error: str | None) -> None:
        with self.tx() as c:
            c.execute("UPDATE pr_drafts SET state = ?, url = ?, error = ? WHERE id = ?",
                      ("opened" if url else "failed", url, error, draft_id))

    # -- learning -------------------------------------------------------------------------

    def add_manual_doc(self, title: str, *, service: str | None, author: str | None) -> str:
        """A postmortem written by hand, with no incident; returns its key (manual-<n>)."""
        with self.tx() as c:
            n = 1 + int(c.execute("SELECT count(*) AS n FROM learning_docs").fetchone()["n"])
            while c.execute("SELECT 1 FROM learning_docs WHERE doc_key = ?", (f"manual-{n}",)).fetchone():
                n += 1
            key = f"manual-{n}"
            c.execute("INSERT INTO learning_docs (doc_key, title, service, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
                      (key, title, service, author, iso(utcnow())))
        return key

    def manual_doc(self, doc_key: str) -> dict[str, Any] | None:
        rows = self.query("SELECT * FROM learning_docs WHERE doc_key = ?", (doc_key,))
        return dict(rows[0]) | {"created_at": parse_ts(rows[0]["created_at"])} if rows else None

    def manual_docs(self) -> list[dict[str, Any]]:
        return [dict(r) | {"created_at": parse_ts(r["created_at"])}
                for r in self.query("SELECT * FROM learning_docs ORDER BY created_at DESC, rowid DESC")]

    def add_input(self, doc_key: str, field: str, value: Any, *, author: str | None) -> None:
        """Record what a person wrote for one field (append-only: every earlier value is kept)."""
        with self.tx() as c:
            c.execute("INSERT INTO learning_inputs (doc_key, field, value, author, at) VALUES (?, ?, ?, ?, ?)",
                      (doc_key, field, json.dumps(value), author, iso(utcnow())))

    def inputs(self, doc_key: str) -> dict[str, dict[str, Any]]:
        """The latest value of each field: {field: {value, author, at}}."""
        out: dict[str, dict[str, Any]] = {}
        for r in self.query("SELECT * FROM learning_inputs WHERE doc_key = ? ORDER BY id", (doc_key,)):
            out[r["field"]] = {"value": json.loads(r["value"]), "author": r["author"], "at": parse_ts(r["at"])}
        return out

    def add_timeline_edit(self, doc_key: str, entry_key: str, *, hidden: bool | None = None,
                          corrected: str | None = None, author: str | None) -> None:
        """Hide, show or correct one merged timeline entry (append-only; the original is never changed)."""
        with self.tx() as c:
            c.execute("INSERT INTO timeline_edits (doc_key, entry_key, hidden, corrected, author, at) "
                      "VALUES (?, ?, ?, ?, ?, ?)",
                      (doc_key, entry_key, None if hidden is None else int(hidden), corrected, author, iso(utcnow())))

    def timeline_edits(self, doc_key: str) -> dict[str, dict[str, Any]]:
        """Per entry: the latest hidden flag and the latest correction ('' means it was removed; None, never set)."""
        out: dict[str, dict[str, Any]] = {}
        for r in self.query("SELECT * FROM timeline_edits WHERE doc_key = ? ORDER BY id", (doc_key,)):
            e = out.setdefault(r["entry_key"], {"hidden": None, "corrected": None, "author": None, "at": None})
            if r["hidden"] is not None:
                e["hidden"] = bool(r["hidden"])
            if r["corrected"] is not None:
                e["corrected"] = r["corrected"]
            e["author"], e["at"] = r["author"], parse_ts(r["at"])
        return out

    def add_action_item(self, doc_key: str, title: str, *, owner: str | None, due: str | None,
                        suggestion: str | None = None, evidence: dict[str, Any] | None = None) -> int:
        now = iso(utcnow())
        with self.tx() as c:
            cur = c.execute("INSERT INTO action_items (doc_key, title, owner, due, status, check_rule, evidence, "
                            "created_at, updated_at) VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?)",
                            (doc_key, title, owner or None, due or None, suggestion, json.dumps(evidence or {}), now, now))
            return int(cur.lastrowid)

    def update_action_item(self, item_id: int, **fields: Any) -> None:
        """Change owner, due, status or title (the audit log keeps the history)."""
        allowed = {"owner", "due", "status", "title"}
        sets = {k: v for k, v in fields.items() if k in allowed and v is not None}
        if "status" in sets and sets["status"] not in ("open", "in progress", "done"):
            raise ValueError("status must be open, in progress or done")
        if not sets:
            return
        with self.tx() as c:
            c.execute(f"UPDATE action_items SET {', '.join(f'{k} = ?' for k in sets)}, updated_at = ? WHERE id = ?",
                      (*[v or None for v in sets.values()], iso(utcnow()), item_id))

    def action_items(self, doc_key: str | None = None) -> list[dict[str, Any]]:
        sql, params = "SELECT * FROM action_items", ()
        if doc_key is not None:
            sql, params = sql + " WHERE doc_key = ?", (doc_key,)
        return [dict(r) | {"evidence": json.loads(r["evidence"] or "{}")} for r in self.query(sql + " ORDER BY id", params)]

    def add_adr_draft(self, doc_key: str, title: str, markdown_for: Any, *, floor: int, author: str | None) -> int:
        """Reserve the next ADR number (above ``floor`` and every earlier draft) and save the draft.

        ``markdown_for(number)`` renders the text, so the number in the text is the one stored."""
        with self.tx() as c:
            top = int(c.execute("SELECT coalesce(max(number), 0) AS n FROM adr_drafts").fetchone()["n"])
            number = max(top, floor) + 1
            c.execute("INSERT INTO adr_drafts (doc_key, number, title, markdown, author, created_at) "
                      "VALUES (?, ?, ?, ?, ?, ?)", (doc_key, number, title, markdown_for(number), author, iso(utcnow())))
        return number

    def adr_drafts(self, doc_key: str | None = None) -> list[dict[str, Any]]:
        sql, params = "SELECT * FROM adr_drafts", ()
        if doc_key is not None:
            sql, params = sql + " WHERE doc_key = ?", (doc_key,)
        return [dict(r) for r in self.query(sql + " ORDER BY number", params)]

    # -- coverage proofs ------------------------------------------------------------------

    def add_proof(self, tool: str, capability: str, *, environment: str, detail: dict[str, Any],
                  at: datetime | None = None) -> int:
        """Record that ``capability`` of ``tool`` was proven against ``environment`` (a lab or live run)."""
        with self.tx() as c:
            cur = c.execute("INSERT INTO coverage_proofs (tool, capability, environment, proven_at, detail) "
                            "VALUES (?, ?, ?, ?, ?)",
                            (tool, capability, environment, iso(at or utcnow()), json.dumps(detail, default=str)))
            return int(cur.lastrowid)

    def proofs(self, tool: str) -> dict[str, dict[str, Any]]:
        """The newest proof of each capability of ``tool``."""
        rows = self.query("SELECT * FROM coverage_proofs WHERE tool = ? ORDER BY proven_at", (tool,))
        return {r["capability"]: {"environment": r["environment"], "proven_at": r["proven_at"],
                                  "detail": json.loads(r["detail"])} for r in rows}

    def import_json_dir(self, directory: Path) -> int:
        """Import ``<dir>/*.json`` evidence bundles from the old file layout. Files are never deleted."""
        count = 0
        for path in sorted(directory.glob("*.json")):
            key = str(path.resolve())
            if self.query("SELECT 1 FROM imports WHERE path = ?", (key,)):
                continue
            try:
                bundle = EvidenceBundle.load(path)
            except ValueError:
                continue
            if self.find_incident(bundle.incident.id) is None:
                self.create_incident(bundle.incident, triage_status="complete", at=bundle.generated_at)
                self.add_timeline(bundle.incident.id, "imported", f"Imported from {path.name}", ts=bundle.generated_at)
                for m in bundle.mitigations:
                    self.add_mitigation(bundle.incident.id, m)
                legacy = bundle.model_copy(update={"mitigations": []})
                if not legacy.verdict_reasons:
                    # v1 bundles predate verdicts: keep their ranking, but never promote it to a likely cause
                    legacy.verdict_reasons = ["imported from a version that did not compute verdicts; rerun triage"]
                self.save_evidence(legacy)
                count += 1
            with self.tx() as c:
                c.execute("INSERT OR IGNORE INTO imports VALUES (?, ?)", (key, iso(utcnow())))
        return count
