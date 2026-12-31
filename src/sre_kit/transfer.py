"""``sre-kit export`` and ``sre-kit import``: one JSON file to carry results off a short-lived machine.

A Killercoda session is deleted after an hour. ``export`` writes the incidents (with their
alerts, evidence, timeline and triage inputs), their postmortems (every version, the inputs
people wrote and the action items), and the GameDay, lab-proof and practice results into one
file. ``import`` reads it on another machine.

Import never overwrites: an incident or postmortem that already exists is skipped and named in
the report, and the same file can't be imported twice. Values are written only into the
kit's own columns (anything else in the file is ignored) with bound parameters. The file is
data, never instructions. A demo export can't be imported into a real database.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from sre_kit.models import utcnow

KIND = "sre-kit-export"
VERSION = 1
MAX_BYTES = 64 * 1024 * 1024

#: tables keyed by incident id (their own ``id`` is renumbered on import)
INCIDENT_TABLES = ("alerts", "evidence", "timeline", "triage_inputs")
#: tables keyed by postmortem doc key (the incident id)
DOC_TABLES = ("postmortems", "learning_inputs", "action_items")
#: results that stand alone
RESULT_TABLES = ("gameday_runs", "coverage_proofs", "practice_runs")


class TransferError(ValueError):
    pass


@dataclass
class ImportReport:
    incidents: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    postmortems: list[str] = field(default_factory=list)
    results: dict[str, int] = field(default_factory=dict)

    def text(self) -> str:
        parts = [f"{len(self.incidents)} incidents imported", f"{len(self.postmortems)} postmortems"]
        parts += [f"{n} {t.replace('_', ' ')}" for t, n in self.results.items()]
        out = "; ".join(parts)
        if self.skipped:
            out += ". Skipped (already here): " + ", ".join(self.skipped)
        return out


def _rows(store: Any, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    return [dict(r) for r in store.query(sql, params)]


def export(store: Any, *, incident_ids: list[str] | None = None, demo: bool = False) -> dict[str, Any]:
    """Everything worth keeping, as one JSON-ready dict."""
    if incident_ids:
        ids = incident_ids
        missing = [i for i in ids if not _rows(store, "SELECT id FROM incidents WHERE id = ?", (i,))]
        if missing:
            raise TransferError(f"no such incident: {', '.join(missing)}")
    else:
        ids = [r["id"] for r in _rows(store, "SELECT id FROM incidents ORDER BY id")]
    incidents = []
    for i in ids:
        inc = _rows(store, "SELECT * FROM incidents WHERE id = ?", (i,))[0]
        inc["_related"] = {t: _rows(store, f"SELECT * FROM {t} WHERE incident_id = ? ORDER BY rowid", (i,))  # noqa: S608 - fixed names
                           for t in INCIDENT_TABLES}
        incidents.append(inc)
    docs = {i: {t: _rows(store, f"SELECT * FROM {t} WHERE doc_key = ? ORDER BY id", (i,)) for t in DOC_TABLES}  # noqa: S608
            for i in ids}
    results = {t: _rows(store, f"SELECT * FROM {t} ORDER BY id") for t in RESULT_TABLES}  # noqa: S608
    return {"kind": KIND, "version": VERSION, "exported_at": utcnow().isoformat(), "demo": demo,
            "incidents": incidents, "postmortems": docs, "results": results}


def dumps(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=1, default=str, ensure_ascii=False)


def _columns(store: Any, table: str) -> list[str]:
    return [r["name"] for r in store.query(f"PRAGMA table_info({table})")]


def _scalar(v: Any) -> Any:
    if v is None or isinstance(v, (str, int, float)):
        return v
    if isinstance(v, bool):
        return int(v)
    return json.dumps(v, default=str)


def _insert(store: Any, table: str, row: dict[str, Any], *, drop: tuple[str, ...] = ("id",),
            set_: dict[str, Any] | None = None) -> int:
    cols = [c for c in _columns(store, table) if c not in drop and (c in row or (set_ and c in set_))]
    vals = [_scalar((set_ or {}).get(c, row.get(c))) for c in cols]
    marks = ", ".join("?" for _ in cols)
    cur = store.conn.execute(f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({marks})", vals)  # noqa: S608
    return int(cur.lastrowid or 0)


def load(text: str | bytes) -> dict[str, Any]:
    if len(text) > MAX_BYTES:
        raise TransferError(f"the file is over {MAX_BYTES // 1024**2} MiB")
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise TransferError(f"not JSON: {e}") from None
    if not isinstance(doc, dict) or doc.get("kind") != KIND:
        raise TransferError("not an sre-kit export file")
    if doc.get("version") != VERSION:
        raise TransferError(f"export version {doc.get('version')!r}; this kit reads version {VERSION}")
    for key, typ in (("incidents", list), ("postmortems", dict), ("results", dict)):
        if not isinstance(doc.get(key), typ):
            raise TransferError(f"{key} is missing or malformed")
    return doc


def import_(store: Any, text: str | bytes, *, demo_store: bool = False) -> ImportReport:
    doc = load(text)
    if doc.get("demo") and not demo_store:
        raise TransferError("this is a demo export; it can't be imported into a real database")
    digest = "export:" + hashlib.sha256(text if isinstance(text, bytes) else text.encode()).hexdigest()
    if store.query("SELECT 1 FROM imports WHERE path = ?", (digest,)):
        raise TransferError("this file was imported already")
    rep = ImportReport()
    with store.lock:
        store.conn.execute("BEGIN IMMEDIATE")
        try:
            new: set[str] = set()
            for inc in doc["incidents"]:
                if not isinstance(inc, dict) or not isinstance(inc.get("id"), str):
                    raise TransferError("an incident without an id")
                iid = inc["id"]
                if store.query("SELECT 1 FROM incidents WHERE id = ?", (iid,)):
                    rep.skipped.append(iid)
                    continue
                _insert(store, "incidents", inc, drop=())
                related = inc.get("_related") if isinstance(inc.get("_related"), dict) else {}
                for t in INCIDENT_TABLES:
                    for row in related.get(t) or []:
                        if not isinstance(row, dict):
                            continue
                        if t == "alerts":
                            if store.query("SELECT 1 FROM alerts WHERE fingerprint = ?", (row.get("fingerprint"),)):
                                continue
                            _insert(store, t, row, drop=(), set_={"incident_id": iid})
                        else:
                            _insert(store, t, row, set_={"incident_id": iid})
                new.add(iid)
                rep.incidents.append(iid)
            for key, tables in doc["postmortems"].items():
                if key not in new or not isinstance(tables, dict):
                    continue
                if store.query("SELECT 1 FROM postmortems WHERE doc_key = ?", (key,)):
                    rep.skipped.append(f"postmortem {key}")
                    continue
                for t in DOC_TABLES:
                    for row in tables.get(t) or []:
                        if isinstance(row, dict):
                            _insert(store, t, row, set_={"doc_key": key})
                if tables.get("postmortems"):
                    rep.postmortems.append(key)
            for t in RESULT_TABLES:
                rows = [r for r in (doc["results"].get(t) or []) if isinstance(r, dict)]
                added = 0
                for row in rows:
                    # two exports of one session both carry its earlier results: keep one copy
                    cols = [c for c in _columns(store, t) if c != "id" and c in row]
                    where = " AND ".join(f"{c} IS ?" for c in cols)
                    if cols and store.query(f"SELECT 1 FROM {t} WHERE {where}",  # noqa: S608 - names from PRAGMA
                                            tuple(_scalar(row[c]) for c in cols)):
                        continue
                    _insert(store, t, row)
                    added += 1
                rep.results[t] = added
            store.conn.execute("INSERT INTO imports (path, imported_at) VALUES (?, ?)",
                               (digest, utcnow().isoformat()))
            store.conn.execute("COMMIT")
        except Exception as e:
            store.conn.execute("ROLLBACK")
            if isinstance(e, TransferError):
                raise
            raise TransferError(f"the file doesn't fit this database: {type(e).__name__}: {e}") from None
    store.audit("transfer.import", "ok", actor="cli", incidents=len(rep.incidents), skipped=len(rep.skipped))
    return rep
