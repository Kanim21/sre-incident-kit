"""Response tables, kept in the same SQLite file as incidents (WAL, one writer at a time).

Escalation timers, page attempts and queued chat messages live here, so they survive a
restart. ``resp_attempts.claim`` is unique: a page for one incident, round, step, person
and channel can be inserted once, so two running copies can never send it twice.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta
from typing import Any

from sre_kit.response.oncall import Override
from sre_kit.store import IncidentStore, iso, parse_ts, utcnow

SCHEMA = """
CREATE TABLE IF NOT EXISTS resp_lease (name TEXT PRIMARY KEY, holder TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS resp_escalations (
  incident_id TEXT PRIMARY KEY, state TEXT NOT NULL, step INTEGER NOT NULL DEFAULT 0,
  round INTEGER NOT NULL DEFAULT 1, next_at TEXT, last_fired_at TEXT, wait_seconds INTEGER NOT NULL DEFAULT 0,
  started_at TEXT NOT NULL, updated_at TEXT NOT NULL, note TEXT, manual INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS resp_attempts (
  id INTEGER PRIMARY KEY, claim TEXT NOT NULL UNIQUE, incident_id TEXT, round INTEGER, step INTEGER,
  person TEXT, channel TEXT, status TEXT NOT NULL, detail TEXT, ref TEXT, test INTEGER NOT NULL DEFAULT 0,
  simulated INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS resp_attempts_incident ON resp_attempts (incident_id);
CREATE TABLE IF NOT EXISTS resp_outbox (
  id INTEGER PRIMARY KEY, incident_id TEXT, platform TEXT NOT NULL, kind TEXT NOT NULL, target TEXT,
  text TEXT NOT NULL, status TEXT NOT NULL, tries INTEGER NOT NULL DEFAULT 0, last_error TEXT,
  created_at TEXT NOT NULL, next_try_at TEXT NOT NULL, sent_at TEXT, simulated INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS resp_overrides (
  id INTEGER PRIMARY KEY, rotation TEXT NOT NULL, person TEXT NOT NULL, start TEXT NOT NULL, end TEXT NOT NULL,
  reason TEXT, swap_id TEXT, created_by TEXT, created_at TEXT NOT NULL, cancelled_at TEXT, cancelled_by TEXT);
CREATE TABLE IF NOT EXISTS resp_roles (
  incident_id TEXT NOT NULL, role TEXT NOT NULL, person TEXT NOT NULL, assigned_at TEXT NOT NULL,
  assigned_by TEXT, PRIMARY KEY (incident_id, role));
CREATE TABLE IF NOT EXISTS resp_tasks (
  incident_id TEXT NOT NULL, role TEXT NOT NULL, item TEXT NOT NULL, done INTEGER NOT NULL,
  by TEXT, at TEXT NOT NULL, PRIMARY KEY (incident_id, role, item));
CREATE TABLE IF NOT EXISTS resp_handovers (
  id INTEGER PRIMARY KEY, incident_id TEXT NOT NULL, role TEXT NOT NULL, from_person TEXT, to_person TEXT NOT NULL,
  note TEXT NOT NULL, by TEXT, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS resp_channels (
  incident_id TEXT NOT NULL, platform TEXT NOT NULL, channel_id TEXT NOT NULL, name TEXT, created INTEGER NOT NULL,
  by TEXT, at TEXT NOT NULL, simulated INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (incident_id, platform));
CREATE TABLE IF NOT EXISTS resp_updates (
  id INTEGER PRIMARY KEY, incident_id TEXT NOT NULL, audience TEXT NOT NULL, text TEXT NOT NULL,
  status TEXT NOT NULL, flags TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL, created_by TEXT,
  approved_at TEXT, approved_by TEXT, auto INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS resp_status (
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, visibility TEXT NOT NULL, incident_id TEXT, title TEXT NOT NULL,
  body TEXT NOT NULL, state TEXT NOT NULL, impact TEXT NOT NULL, components TEXT NOT NULL,
  starts_at TEXT, ends_at TEXT, created_at TEXT NOT NULL, created_by TEXT, update_id INTEGER);
CREATE TABLE IF NOT EXISTS resp_health (
  channel TEXT PRIMARY KEY, last_ok_at TEXT, last_ok_detail TEXT, last_fail_at TEXT, last_fail_detail TEXT,
  last_test_at TEXT, last_test_ok INTEGER, last_test_detail TEXT);
"""


def _row(r: Any) -> dict[str, Any]:
    return dict(r) if r is not None else None  # type: ignore[return-value]


class ResponseStore:
    """The Response tables on an ``IncidentStore``'s connection."""

    def __init__(self, store: IncidentStore) -> None:
        self.db = store
        with store.lock:
            store.conn.executescript(SCHEMA)

    # -- the lease: one copy pages at a time ----------------------------------------------

    def take_lease(self, name: str, holder: str, ttl: timedelta, now: datetime) -> bool:
        """Hold ``name`` until ``now + ttl``. Another holder gets it only after it expires."""
        with self.db.tx() as c:
            r = c.execute("SELECT holder, expires_at FROM resp_lease WHERE name = ?", (name,)).fetchone()
            if r and r["holder"] != holder and parse_ts(r["expires_at"]) > now:
                return False
            c.execute("INSERT INTO resp_lease VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET holder = excluded.holder,"
                      " expires_at = excluded.expires_at", (name, holder, iso(now + ttl)))
            return True

    def release_lease(self, name: str, holder: str) -> None:
        with self.db.tx() as c:
            c.execute("DELETE FROM resp_lease WHERE name = ? AND holder = ?", (name, holder))

    def lease(self, name: str) -> dict[str, Any] | None:
        rows = self.db.query("SELECT * FROM resp_lease WHERE name = ?", (name,))
        return dict(rows[0]) if rows else None

    # -- escalations ----------------------------------------------------------------------

    def escalation(self, incident_id: str) -> dict[str, Any] | None:
        rows = self.db.query("SELECT * FROM resp_escalations WHERE incident_id = ?", (incident_id,))
        return dict(rows[0]) if rows else None

    def escalations(self, state: str | None = None) -> list[dict[str, Any]]:
        sql, params = "SELECT * FROM resp_escalations", ()
        if state:
            sql, params = sql + " WHERE state = ?", (state,)
        return [dict(r) for r in self.db.query(sql + " ORDER BY started_at DESC", params)]

    def start_escalation(self, incident_id: str, now: datetime, *, state: str = "paging", manual: bool = False,
                         note: str | None = None) -> bool:
        """Start one escalation per incident (a repeat start is ignored)."""
        with self.db.tx() as c:
            cur = c.execute("INSERT OR IGNORE INTO resp_escalations (incident_id, state, step, round, next_at, "
                            "started_at, updated_at, note, manual) VALUES (?, ?, 0, 1, ?, ?, ?, ?, ?)",
                            (incident_id, state, iso(now), iso(now), iso(now), note, int(manual)))
            return cur.rowcount == 1

    def update_escalation(self, incident_id: str, **fields: Any) -> None:
        fields["updated_at"] = iso(utcnow())
        for k in ("next_at", "last_fired_at"):
            if isinstance(fields.get(k), datetime):
                fields[k] = iso(fields[k])
        sets = ", ".join(f"{k} = ?" for k in fields)
        with self.db.tx() as c:
            c.execute(f"UPDATE resp_escalations SET {sets} WHERE incident_id = ?", (*fields.values(), incident_id))

    # -- attempts -------------------------------------------------------------------------

    def claim(self, claim: str, *, incident_id: str | None, round_: int | None, step: int | None,
              person: str | None, channel: str | None, now: datetime, test: bool = False,
              status: str = "sending", detail: str = "") -> int | None:
        """Insert an attempt before sending it. None when that page was already claimed (by this or another copy)."""
        with self.db.tx() as c:
            cur = c.execute("INSERT OR IGNORE INTO resp_attempts (claim, incident_id, round, step, person, channel,"
                            " status, detail, test, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                            (claim, incident_id, round_, step, person, channel, status, detail, int(test),
                             iso(now), iso(now)))
            return int(cur.lastrowid) if cur.rowcount == 1 else None

    def finish_attempt(self, attempt_id: int, status: str, detail: str, *, ref: str | None = None,
                       simulated: bool = False) -> None:
        with self.db.tx() as c:
            c.execute("UPDATE resp_attempts SET status = ?, detail = ?, ref = COALESCE(?, ref), simulated = ?,"
                      " updated_at = ? WHERE id = ?",
                      (status, detail[:500], ref, int(simulated), iso(utcnow()), attempt_id))

    def attempts(self, incident_id: str | None = None, *, limit: int = 500, test: bool | None = None,
                 status: str | None = None) -> list[dict[str, Any]]:
        where, params = [], []
        if incident_id is not None:
            where.append("incident_id = ?")
            params.append(incident_id)
        if test is not None:
            where.append("test = ?")
            params.append(int(test))
        if status:
            where.append("status = ?")
            params.append(status)
        sql = "SELECT * FROM resp_attempts" + (" WHERE " + " AND ".join(where) if where else "")
        return [dict(r) for r in self.db.query(sql + " ORDER BY id DESC LIMIT ?", (*params, limit))]

    def attempt(self, attempt_id: int) -> dict[str, Any]:
        rows = self.db.query("SELECT * FROM resp_attempts WHERE id = ?", (attempt_id,))
        if not rows:
            raise KeyError(attempt_id)
        return dict(rows[0])

    def pages_since(self, since: datetime) -> int:
        """Real pages (not tests, not 'nobody on call' records) created since ``since``."""
        rows = self.db.query("SELECT COUNT(*) AS n FROM resp_attempts WHERE test = 0 AND person IS NOT NULL "
                             "AND created_at >= ?", (iso(since),))
        return int(rows[0]["n"])

    # -- outbox: chat messages wait here until the chat service takes them --------------------

    def enqueue(self, platform: str, kind: str, text: str, *, target: str | None, incident_id: str | None,
                now: datetime) -> int:
        with self.db.tx() as c:
            cur = c.execute("INSERT INTO resp_outbox (incident_id, platform, kind, target, text, status, created_at, "
                            "next_try_at) VALUES (?, ?, ?, ?, ?, 'queued', ?, ?)",
                            (incident_id, platform, kind, target, text, iso(now), iso(now)))
            return int(cur.lastrowid)

    def outbox(self, *, status: str | None = None, due: datetime | None = None, incident_id: str | None = None,
               limit: int = 200) -> list[dict[str, Any]]:
        where, params = [], []
        if status:
            where.append("status = ?")
            params.append(status)
        if due is not None:
            where.append("next_try_at <= ?")
            params.append(iso(due))
        if incident_id:
            where.append("incident_id = ?")
            params.append(incident_id)
        sql = "SELECT * FROM resp_outbox" + (" WHERE " + " AND ".join(where) if where else "")
        return [dict(r) for r in self.db.query(sql + " ORDER BY id LIMIT ?", (*params, limit))]

    def outbox_item(self, item_id: int) -> dict[str, Any]:
        rows = self.db.query("SELECT * FROM resp_outbox WHERE id = ?", (item_id,))
        if not rows:
            raise KeyError(item_id)
        return dict(rows[0])

    def outbox_result(self, item_id: int, *, ok: bool, error: str | None, now: datetime, give_up_after: int,
                      simulated: bool = False) -> None:
        with self.db.tx() as c:
            r = c.execute("SELECT tries FROM resp_outbox WHERE id = ?", (item_id,)).fetchone()
            tries = int(r["tries"]) + 1
            if ok:
                c.execute("UPDATE resp_outbox SET status = 'sent', tries = ?, sent_at = ?, last_error = NULL, "
                          "simulated = ? WHERE id = ?", (tries, iso(now), int(simulated), item_id))
                return
            wait = min(30 * 2 ** (tries - 1), 900)
            status = "failed" if tries >= give_up_after else "queued"
            c.execute("UPDATE resp_outbox SET status = ?, tries = ?, last_error = ?, next_try_at = ? WHERE id = ?",
                      (status, tries, (error or "")[:300], iso(now + timedelta(seconds=wait)), item_id))

    def retry_outbox(self, item_id: int, now: datetime) -> None:
        with self.db.tx() as c:
            c.execute("UPDATE resp_outbox SET status = 'queued', tries = 0, next_try_at = ? WHERE id = ? "
                      "AND status = 'failed'", (iso(now), item_id))

    # -- overrides and swaps --------------------------------------------------------------

    def add_override(self, rotation: str, person: str, start: datetime, end: datetime, *, reason: str, by: str,
                     swap_id: str | None = None) -> int:
        with self.db.tx() as c:
            cur = c.execute("INSERT INTO resp_overrides (rotation, person, start, end, reason, swap_id, created_by, "
                            "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (rotation, person, iso(start), iso(end), reason, swap_id, by, iso(utcnow())))
            return int(cur.lastrowid)

    def add_swap(self, rotation: str, a: tuple[str, datetime, datetime], b: tuple[str, datetime, datetime], *,
                 reason: str, by: str) -> str:
        """Two people trade shifts: ``a``'s person covers the first time, ``b``'s person the second."""
        sid = uuid.uuid4().hex[:10]
        self.add_override(rotation, a[0], a[1], a[2], reason=reason, by=by, swap_id=sid)
        self.add_override(rotation, b[0], b[1], b[2], reason=reason, by=by, swap_id=sid)
        return sid

    def cancel_override(self, override_id: int, by: str) -> None:
        """Cancel an override (both halves of a swap)."""
        r = self.db.query("SELECT swap_id FROM resp_overrides WHERE id = ? AND cancelled_at IS NULL", (override_id,))
        if not r:
            raise KeyError(override_id)
        with self.db.tx() as c:
            if r[0]["swap_id"]:
                c.execute("UPDATE resp_overrides SET cancelled_at = ?, cancelled_by = ? WHERE swap_id = ?",
                          (iso(utcnow()), by, r[0]["swap_id"]))
            else:
                c.execute("UPDATE resp_overrides SET cancelled_at = ?, cancelled_by = ? WHERE id = ?",
                          (iso(utcnow()), by, override_id))

    def overrides(self, *, include_past: bool = False, now: datetime | None = None) -> list[Override]:
        sql = "SELECT * FROM resp_overrides WHERE cancelled_at IS NULL"
        params: tuple[Any, ...] = ()
        if not include_past:
            sql, params = sql + " AND end > ?", (iso((now or utcnow()) - timedelta(days=40)),)
        return [Override(r["id"], r["rotation"], r["person"], parse_ts(r["start"]), parse_ts(r["end"]),
                         r["reason"] or "", r["swap_id"]) for r in self.db.query(sql + " ORDER BY id", params)]

    def override_rows(self, now: datetime) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.query("SELECT * FROM resp_overrides WHERE cancelled_at IS NULL AND end > ? "
                                               "ORDER BY start", (iso(now),))]

    # -- roles, tasks, hand-overs ---------------------------------------------------------

    def set_role(self, incident_id: str, role: str, person: str, by: str) -> None:
        with self.db.tx() as c:
            c.execute("INSERT INTO resp_roles VALUES (?, ?, ?, ?, ?) ON CONFLICT(incident_id, role) DO UPDATE SET "
                      "person = excluded.person, assigned_at = excluded.assigned_at, assigned_by = excluded.assigned_by",
                      (incident_id, role, person, iso(utcnow()), by))

    def roles(self, incident_id: str) -> dict[str, dict[str, Any]]:
        return {r["role"]: dict(r) for r in self.db.query("SELECT * FROM resp_roles WHERE incident_id = ?",
                                                           (incident_id,))}

    def set_task(self, incident_id: str, role: str, item: str, done: bool, by: str) -> None:
        with self.db.tx() as c:
            c.execute("INSERT INTO resp_tasks VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(incident_id, role, item) DO UPDATE "
                      "SET done = excluded.done, by = excluded.by, at = excluded.at",
                      (incident_id, role, item, int(done), by, iso(utcnow())))

    def tasks(self, incident_id: str) -> dict[tuple[str, str], dict[str, Any]]:
        return {(r["role"], r["item"]): dict(r)
                for r in self.db.query("SELECT * FROM resp_tasks WHERE incident_id = ?", (incident_id,))}

    def add_handover(self, incident_id: str, role: str, from_person: str | None, to_person: str, note: str,
                     by: str) -> None:
        with self.db.tx() as c:
            c.execute("INSERT INTO resp_handovers (incident_id, role, from_person, to_person, note, by, at) "
                      "VALUES (?, ?, ?, ?, ?, ?, ?)", (incident_id, role, from_person, to_person, note, by,
                                                       iso(utcnow())))

    def handovers(self, incident_id: str) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.query("SELECT * FROM resp_handovers WHERE incident_id = ? ORDER BY id DESC",
                                               (incident_id,))]

    # -- chat channels --------------------------------------------------------------------

    def set_channel(self, incident_id: str, platform: str, channel_id: str, name: str | None, *, created: bool,
                    by: str, simulated: bool = False) -> None:
        with self.db.tx() as c:
            c.execute("INSERT INTO resp_channels VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(incident_id, platform) "
                      "DO UPDATE SET channel_id = excluded.channel_id, name = excluded.name, created = excluded.created,"
                      " by = excluded.by, at = excluded.at, simulated = excluded.simulated",
                      (incident_id, platform, channel_id, name, int(created), by, iso(utcnow()), int(simulated)))

    def channel(self, incident_id: str, platform: str = "slack") -> dict[str, Any] | None:
        rows = self.db.query("SELECT * FROM resp_channels WHERE incident_id = ? AND platform = ?",
                             (incident_id, platform))
        return dict(rows[0]) if rows else None

    def incident_for_channel(self, channel_id: str, platform: str = "slack") -> str | None:
        rows = self.db.query("SELECT incident_id FROM resp_channels WHERE channel_id = ? AND platform = ? "
                             "ORDER BY at DESC", (channel_id, platform))
        return rows[0]["incident_id"] if rows else None

    def channel_ids(self, platform: str = "slack") -> set[str]:
        return {r["channel_id"] for r in self.db.query("SELECT channel_id FROM resp_channels WHERE platform = ?",
                                                       (platform,))}

    # -- updates and the status page ------------------------------------------------------

    def add_update(self, incident_id: str, audience: str, text: str, *, status: str, flags: list[dict[str, Any]],
                   by: str | None, auto: bool = False, approved: bool = False) -> int:
        now = iso(utcnow())
        with self.db.tx() as c:
            cur = c.execute("INSERT INTO resp_updates (incident_id, audience, text, status, flags, created_at, "
                            "created_by, approved_at, approved_by, auto) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (incident_id, audience, text, status, json.dumps(flags), now, by,
                             now if approved else None, by if approved else None, int(auto)))
            return int(cur.lastrowid)

    def updates(self, incident_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        sql, params = "SELECT * FROM resp_updates", ()
        if incident_id:
            sql, params = sql + " WHERE incident_id = ?", (incident_id,)
        out = []
        for r in self.db.query(sql + " ORDER BY id DESC LIMIT ?", (*params, limit)):
            d = dict(r)
            d["flags"] = json.loads(d["flags"] or "[]")
            out.append(d)
        return out

    def add_status(self, *, kind: str, visibility: str, incident_id: str | None, title: str, body: str, state: str,
                   impact: str, components: list[str], by: str | None, starts_at: datetime | None = None,
                   ends_at: datetime | None = None, update_id: int | None = None) -> int:
        with self.db.tx() as c:
            cur = c.execute("INSERT INTO resp_status (kind, visibility, incident_id, title, body, state, impact, "
                            "components, starts_at, ends_at, created_at, created_by, update_id) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (kind, visibility, incident_id, title, body, state, impact, json.dumps(components),
                             iso(starts_at) if starts_at else None, iso(ends_at) if ends_at else None,
                             iso(utcnow()), by, update_id))
            return int(cur.lastrowid)

    def status_entries(self, visibility: str | None = None, since: datetime | None = None) -> list[dict[str, Any]]:
        where, params = [], []
        if visibility:
            where.append("visibility = ?")
            params.append(visibility)
        if since is not None:
            where.append("created_at >= ?")
            params.append(iso(since))
        sql = "SELECT * FROM resp_status" + (" WHERE " + " AND ".join(where) if where else "")
        out = []
        for r in self.db.query(sql + " ORDER BY id DESC", tuple(params)):
            d = dict(r)
            d["components"] = json.loads(d["components"])
            out.append(d)
        return out

    # -- delivery health ------------------------------------------------------------------

    def health_ok(self, channel: str, detail: str, now: datetime, *, test: bool = False) -> None:
        self._health(channel, now, ok=True, detail=detail, test=test)

    def health_fail(self, channel: str, detail: str, now: datetime, *, test: bool = False) -> None:
        self._health(channel, now, ok=False, detail=detail, test=test)

    def _health(self, channel: str, now: datetime, *, ok: bool, detail: str, test: bool) -> None:
        col = "last_ok" if ok else "last_fail"
        with self.db.tx() as c:
            c.execute("INSERT OR IGNORE INTO resp_health (channel) VALUES (?)", (channel,))
            c.execute(f"UPDATE resp_health SET {col}_at = ?, {col}_detail = ? WHERE channel = ?",
                      (iso(now), detail[:300], channel))
            if test:
                c.execute("UPDATE resp_health SET last_test_at = ?, last_test_ok = ?, last_test_detail = ? "
                          "WHERE channel = ?", (iso(now), int(ok), detail[:300], channel))

    def health(self) -> dict[str, dict[str, Any]]:
        return {r["channel"]: dict(r) for r in self.db.query("SELECT * FROM resp_health")}
