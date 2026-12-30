"""The static status site, in a public and an internal version, with an RSS feed.

Built as plain files (HTML, CSS, RSS; no scripts) that you host somewhere else, such as
GitHub Pages, so the page stays up when your own systems are down. The kit writes the
files; it never uploads or pushes them.

* **Public**: only text a person approved word for word (incident updates and maintenance).
  With nothing approved it says "No known issues" and when it was generated, never "all
  systems operational", because the kit can't know that.
* **Internal**: every open incident in the kit, by component, plus responder updates that
  were posted (automatically when ``status_page.internal_auto`` is on).
"""

from __future__ import annotations

import html
from datetime import datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from typing import Any

from sre_kit.config import Config
from sre_kit.response.store import ResponseStore
from sre_kit.response.updates import IMPACT_TEXT, IMPACTS, components_for, default_impact
from sre_kit.store import IncidentStore, parse_ts

RANK = {"none": 0, "maintenance": 1, "degraded": 2, "partial_outage": 3, "major_outage": 4}
CSS = """body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem;
color:#1b1f24;background:#fff;line-height:1.5}h1{font-size:1.6rem}h2{font-size:1.15rem;margin-top:2rem}
.comp{display:flex;justify-content:space-between;border:1px solid #d0d7de;border-radius:6px;padding:.6rem .9rem;margin:.4rem 0}
.s-none{color:#57606a}.s-degraded{color:#9a6700}.s-partial_outage{color:#bc4c00}.s-major_outage{color:#cf222e}
.s-maintenance{color:#0969da}.entry{border-left:3px solid #d0d7de;padding:.2rem .9rem;margin:1rem 0}
.meta{color:#57606a;font-size:.9rem}.banner{background:#fff8c5;border:1px solid #d4a72c;padding:.5rem .8rem;border-radius:6px}
footer{margin-top:3rem;color:#57606a;font-size:.85rem}
@media (prefers-color-scheme:dark){body{background:#0d1117;color:#e6edf3}.comp{border-color:#30363d}.meta,footer{color:#8b949e}}
"""


def _e(text: Any) -> str:
    return html.escape(str(text if text is not None else ""), quote=True)


def _t(ts: str | datetime | None) -> str:
    if ts is None:
        return ""
    d = parse_ts(ts) if isinstance(ts, str) else ts
    return d.strftime("%d %b %Y %H:%M UTC")


def model(config: Config, store: IncidentStore, rs: ResponseStore, visibility: str, now: datetime) -> dict[str, Any]:
    """What the page shows, as data (the dashboard previews this too)."""
    sp = config.response.status_page
    since = now - timedelta(days=sp.history_days)
    rows = [r for r in rs.status_entries(since=since)
            if visibility == "internal" or r["visibility"] == "public"]
    current: dict[str, dict[str, Any]] = {}
    for r in rows:  # newest first: the first row per incident is its latest state
        if r["kind"] == "incident" and r["incident_id"] not in current:
            current[r["incident_id"]] = r
    active = [r for r in current.values() if r["state"] != "resolved"]
    maint = [r for r in rows if r["kind"] == "maintenance"]
    live_m = [m for m in maint if m["starts_at"] and parse_ts(m["starts_at"]) <= now < parse_ts(m["ends_at"])]
    upcoming = [m for m in maint if m["starts_at"] and parse_ts(m["starts_at"]) > now]
    impacts: dict[str, list[tuple[str, str]]] = {k: [] for k in sp.components}
    for r in active + live_m:
        for c in r["components"]:
            if c in impacts:
                impacts[c].append((r["impact"], r["title"]))
    kit_open: list[dict[str, Any]] = []
    if visibility == "internal":
        for rec in store.list_incidents(limit=200):
            if rec.status == "resolved":
                continue
            comps = components_for(config, rec.incident.service)
            imp = default_impact(rec)
            kit_open.append({"id": rec.id, "service": rec.incident.service, "severity": rec.incident.severity.value,
                             "status": rec.status, "summary": rec.incident.summary or rec.incident.alertname,
                             "components": comps, "impact": imp, "started": rec.created_at.isoformat()})
            for c in comps:
                impacts[c].append((imp, f"{rec.id} ({rec.incident.severity.value})"))
    comps_out = []
    for key, comp in sp.components.items():
        worst = max((i for i, _ in impacts[key]), key=lambda i: RANK[i], default="none")
        comps_out.append({"key": key, "name": comp.name, "impact": worst, "impact_text": IMPACT_TEXT[worst],
                          "because": [t for _, t in impacts[key]]})
    history: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        if r["kind"] == "incident":
            history.setdefault(r["incident_id"], []).append(r)
    return {"title": sp.title, "visibility": visibility, "generated_at": now.isoformat(), "components": comps_out,
            "active": active, "maintenance_now": live_m, "maintenance_upcoming": upcoming, "kit_open": kit_open,
            "history": list(history.values()), "entries": rows, "public_url": sp.public_url}


def _entry(r: dict[str, Any], config: Config) -> str:
    comps = ", ".join(config.response.status_page.components[c].name for c in r["components"]
                      if c in config.response.status_page.components)
    when = (f"{_t(r['starts_at'])} to {_t(r['ends_at'])}" if r["kind"] == "maintenance"
            else f"{_e(r['state'].capitalize())} · {_t(r['created_at'])}")
    return (f'<div class="entry" id="entry-{int(r["id"])}"><strong>{_e(r["title"])}</strong>'
            f'<p>{_e(r["body"])}</p><p class="meta">{when}{" · " + _e(comps) if comps else ""}</p></div>')


def _page(title: str, body: str, m: dict[str, Any], nav: str) -> str:
    internal = m["visibility"] == "internal"
    banner = ('<p class="banner">Internal status page: includes unapproved incidents from the kit. '
              'Do not publish it.</p>' if internal else "")
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width, initial-scale=1"><meta name="robots" content="{"noindex" if internal else "all"}">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'self\'; '
            'img-src \'self\'; base-uri \'none\'; form-action \'none\'">'
            f'<title>{_e(title)}</title><link rel="stylesheet" href="style.css">'
            f'<link rel="alternate" type="application/rss+xml" title="{_e(m["title"])}" href="feed.xml"></head><body>'
            f'{banner}<h1>{_e(m["title"])}{" (internal)" if internal else ""}</h1>{nav}{body}'
            f'<footer>Generated {_t(m["generated_at"])}. This page is a static snapshot: it changes only when it is '
            f'rebuilt and uploaded. <a href="feed.xml">RSS</a></footer></body></html>')


def render(config: Config, store: IncidentStore, rs: ResponseStore, visibility: str, now: datetime) -> dict[str, bytes]:
    """The site's files: index.html, history.html, feed.xml and style.css."""
    m = model(config, store, rs, visibility, now)
    nav = '<p><a href="index.html">Current status</a> · <a href="history.html">History</a></p>'
    parts = ["<h2>Components</h2>"]
    if not m["components"]:
        parts.append("<p>No components are configured (response.status_page.components).</p>")
    for c in m["components"]:
        parts.append(f'<div class="comp"><span>{_e(c["name"])}</span>'
                     f'<span class="s-{_e(c["impact"])}">{_e(c["impact_text"])}</span></div>')
    parts.append("<h2>Current incidents</h2>")
    parts.extend(_entry(r, config) for r in m["active"]) if m["active"] else parts.append(
        "<p>No incidents posted.</p>" if visibility == "public" else "<p>No posted incidents.</p>")
    if visibility == "internal":
        parts.append("<h2>Open in the kit</h2>")
        if not m["kit_open"]:
            parts.append("<p>None.</p>")
        for k in m["kit_open"]:
            parts.append(f'<div class="entry"><strong>{_e(k["id"])}</strong> {_e(k["severity"])}, {_e(k["status"])}'
                         f'<p>{_e(k["summary"])}</p><p class="meta">{_e(k["service"])} · since {_t(k["started"])}</p></div>')
    parts.append("<h2>Maintenance</h2>")
    ms = m["maintenance_now"] + m["maintenance_upcoming"]
    parts.extend(_entry(r, config) for r in ms) if ms else parts.append("<p>None scheduled.</p>")
    index = _page(m["title"], "".join(parts), m, nav)
    hist = ["<h2>History</h2>"]
    if not m["history"]:
        hist.append(f"<p>Nothing posted in the last {config.response.status_page.history_days} days.</p>")
    for entries in m["history"]:
        hist.append("<section>" + "".join(_entry(r, config) for r in entries) + "</section>")
    history = _page(f"History · {m['title']}", "".join(hist), m, nav)
    return {"index.html": index.encode(), "history.html": history.encode(), "feed.xml": _rss(m, config, now).encode(),
            "style.css": CSS.encode()}


def _rss(m: dict[str, Any], config: Config, now: datetime) -> str:
    base = (m["public_url"] or "").rstrip("/")
    items = []
    for r in m["entries"][:50]:
        link = f"{base}/history.html#entry-{int(r['id'])}" if base else f"history.html#entry-{int(r['id'])}"
        label = "Maintenance" if r["kind"] == "maintenance" else r["state"].capitalize()
        items.append(f"<item><title>{_e(label)}: {_e(r['title'])}</title><link>{_e(link)}</link>"
                     f"<guid isPermaLink=\"false\">sre-kit-status-{m['visibility']}-{int(r['id'])}</guid>"
                     f"<pubDate>{format_datetime(parse_ts(r['created_at']))}</pubDate>"
                     f"<description>{_e(r['body'])}</description></item>")
    return ('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
            f"<title>{_e(m['title'])}{' (internal)' if m['visibility'] == 'internal' else ''}</title>"
            f"<link>{_e(base + '/' if base else 'index.html')}</link><description>Status updates</description>"
            f"<lastBuildDate>{format_datetime(now)}</lastBuildDate>{''.join(items)}</channel></rss>")


def build(config: Config, store: IncidentStore, rs: ResponseStore, out_dir: Path, now: datetime) -> dict[str, list[str]]:
    """Write both sites under ``out_dir`` (public/ and internal/). Returns the files written."""
    written: dict[str, list[str]] = {}
    for vis in ("public", "internal"):
        d = out_dir / vis
        d.mkdir(parents=True, exist_ok=True)
        files = render(config, store, rs, vis, now)
        for name, data in files.items():
            (d / name).write_bytes(data)
        written[vis] = [str(d / n) for n in files]
    return written


__all__ = ["IMPACTS", "build", "model", "render"]
