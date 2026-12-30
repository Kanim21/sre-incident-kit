"""Update drafts for responders, managers and customers, and the check that public text must pass.

Drafts are built from the incident's recorded state (no LLM). The customer draft, and any
text a person writes for the public page, goes through ``sanitize_public``:

* **removed**: internal hostnames, IP addresses, pod names, people's names, email
  addresses, chat mentions, secrets, and every sentence that suggests a cause
  (a cause is never public until a person writes it deliberately and accepts the flag);
* **flagged** (left in, but a person must accept each flag before approving): other domain
  names and links, numbers that make a claim (percentages, durations), and words with
  legal or security weight.

Text from alerts and chat is untrusted: it only ever becomes text, never markup or a command.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sre_kit.config import Config
from sre_kit.models import Severity
from sre_kit.redact import redact
from sre_kit.store import IncidentRecord, IncidentStore

AUDIENCES = ("responders", "managers", "customers")
IMPACTS = ("degraded", "partial_outage", "major_outage", "maintenance")
IMPACT_TEXT = {"none": "No known issues", "degraded": "Degraded performance", "partial_outage": "Partial outage",
               "major_outage": "Major outage", "maintenance": "Under maintenance"}
PUBLIC_STATES = ("investigating", "identified", "monitoring", "resolved")

_INTERNAL_HOST = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:internal|local|lan|corp|intranet|svc|home|private|localdomain)"
    r"(?:\.[a-z0-9.-]+)?(?::\d{1,5})?\b", re.I)
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b|\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b", re.I)
_POD = re.compile(r"\b[a-z0-9]+(?:-[a-z0-9]+)*-[a-z0-9]{8,10}-[a-z0-9]{5}\b")
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_MENTION = re.compile(r"<[@#!][^>]{1,40}>|@[A-Za-z][\w.-]{1,30}")
_URL = re.compile(r"\bhttps?://[^\s<>\"']+", re.I)
_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,24}\b", re.I)
_CAUSE = re.compile(
    r"\b(caused?\b|causing|due to|root[- ]cause|because|suspect\w*|likely|probabl[ey]|we believe|we think|appears? to|"
    r"seems?|deploy\w*|release[ds]?\b|roll(?:ed|ing)?[ -]?back|revert\w*|commit\w*|pull request|merge[ds]?\b|bug\b|"
    r"misconfig\w*|regression|config(?:uration)? change|v\d+(?:\.\d+)+|feature flag|memory leak|\boom\b|"
    r"out of memory|crash\w*|human error|mistake|upstream|vendor|provider|third[- ]party|certificate|dns\b)", re.I)
_DOUBT = re.compile(
    r"\b(data loss|lost data|breach\w*|security|attack\w*|hack\w*|leak\w*|compromis\w*|refund\w*|compensat\w*|sla\b|"
    r"never|guarantee\w*|all customers|no customers|no impact|fully|permanent\w*)\b", re.I)
_CLAIM = re.compile(r"\b\d+(?:\.\d+)?\s?(?:%|percent\b|minutes?\b|mins?\b|hours?\b|hrs?\b|seconds?\b|ms\b)", re.I)
_CODE = re.compile(r"\b\w+_\w+\b|\b[a-z]+[A-Z]\w+\b|(?:/[\w.-]+){2,}")
_MARKUP = re.compile(r"[<>{}]")
_SENTENCES = re.compile(r"(?<=[.!?])\s+|\n+")


@dataclass
class Sanitized:
    text: str
    removed: list[dict[str, str]] = field(default_factory=list)
    flags: list[dict[str, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"text": self.text, "removed": self.removed, "flags": self.flags}


def known_names(config: Config, store: IncidentStore | None = None, extra: list[str] | None = None) -> list[str]:
    """Names to keep off the public page: configured people, and everyone recorded acting on incidents."""
    names: set[str] = set()
    for key, p in config.response.people.items():
        names.update({p.name, key})
        first = p.name.split()[0]
        if len(first) >= 3:
            names.add(first)
    if store is not None:
        for r in store.query("SELECT DISTINCT acknowledged_by AS n FROM incidents UNION SELECT DISTINCT resolved_by "
                             "FROM incidents UNION SELECT DISTINCT lead FROM incidents UNION SELECT DISTINCT person "
                             "FROM resp_roles UNION SELECT DISTINCT author FROM timeline"):
            n = (r["n"] or "").strip()
            if n and len(n) >= 3 and not re.search(r"dashboard|sre-kit|console|tool|webhook|demo|system|poller", n, re.I):
                names.add(n)
    names.update(extra or [])
    return sorted((n for n in names if n), key=len, reverse=True)


def sanitize_public(text: str, names: list[str], *, component_names: list[str] | None = None) -> Sanitized:
    """Clean ``text`` for the public status page (see the module docstring)."""
    out = Sanitized("")
    keep_words = {c.lower() for c in component_names or []}
    kept: list[str] = []
    for sentence in _SENTENCES.split(text.replace("\r", "")):
        s = sentence.strip()
        if not s:
            continue
        m = _CAUSE.search(s)
        if m:
            out.removed.append({"kind": "suspected cause", "text": s,
                                "why": f"mentions {m.group(0)!r}: causes are never published from a draft"})
            continue
        if redact(s) != s:
            out.removed.append({"kind": "secret", "text": "(a sentence with a value that looks like a secret)",
                                "why": "secrets never leave the kit"})
            continue
        internal = None
        for kind, rx in (("internal address", _INTERNAL_HOST), ("IP address", _IP), ("pod name", _POD),
                         ("email address", _EMAIL), ("chat mention", _MENTION)):
            hit = rx.search(s)
            if hit:
                internal = {"kind": kind, "text": s, "why": f"contains {hit.group(0)!r}, which is internal"}
                break
        if internal:  # the whole sentence goes: what is left of it would not read well, or would hint
            out.removed.append(internal)
            continue
        for n in names:
            if n.lower() in keep_words:
                continue
            rx = re.compile(r"(?<![\w-])" + re.escape(n) + r"(?![\w-])", re.I)
            if rx.search(s):
                out.removed.append({"kind": "person's name", "text": n, "why": "names stay off the public page"})
                s = rx.sub("our team", s)
        s = re.sub(r"\s{2,}", " ", re.sub(r"\(\s*\)|\[\s*\]", "", s)).strip(" ,;:")
        if not s or not re.search(r"[A-Za-z]", s):
            continue
        for rx, kind, why in ((_URL, "link", "check that this link is public"),
                              (_DOMAIN, "domain name", "check that this name is public"),
                              (_CLAIM, "number", "a number is a promise: check it"),
                              (_DOUBT, "sensitive word", "words with legal or security weight need care"),
                              (_CODE, "technical term", "looks internal or technical"),
                              (_MARKUP, "markup character", "shown as plain text, never as markup")):
            for hit in rx.findall(s):
                hit = hit if isinstance(hit, str) else hit[0]
                if kind == "domain name" and any(hit in u for u in _URL.findall(s)):
                    continue
                out.flags.append({"kind": kind, "text": hit, "why": why})
        s = s[0].upper() + s[1:]
        kept.append(s if s[-1] in ".!?" else s + ".")
    out.text = " ".join(kept)
    seen = set()
    out.flags = [f for f in out.flags if not ((f["kind"], f["text"]) in seen or seen.add((f["kind"], f["text"])))]
    return out


def components_for(config: Config, service: str) -> list[str]:
    """The status-page components a service's incidents affect."""
    return [k for k, c in config.response.status_page.components.items() if service in c.services]


def default_impact(rec: IncidentRecord) -> str:
    return {Severity.PAGE: "partial_outage", Severity.TICKET: "degraded"}.get(rec.incident.severity, "degraded")


def _dur(delta: timedelta) -> str:
    m = int(delta.total_seconds() // 60)
    return f"{m} min" if m < 90 else f"{m // 60} h {m % 60:02d} min"


def _clock(t: datetime) -> str:
    return t.strftime("%H:%M UTC")


def state_word(rec: IncidentRecord) -> str:
    return {"open": "investigating (not acknowledged yet)", "acknowledged": "acknowledged, being worked on",
            "resolved": "resolved"}[rec.status]


def draft(config: Config, store: IncidentStore, rec: IncidentRecord, audience: str, *, now: datetime,
          lead_name: str | None, next_due: datetime | None) -> str:
    """A starting point a person edits. Built only from recorded facts."""
    inc = rec.incident
    nxt = f" Next update by {_clock(next_due)}." if next_due and rec.status != "resolved" else ""
    if audience == "responders":
        bundle = (store.evidence_history(rec.id) or [None])[-1]
        tri = ""
        if bundle is not None:
            tri = f" Triage verdict: {bundle.verdict.replace('_', ' ')}"
            tri += f" (leading change {bundle.likely_change_id})." if bundle.likely_change_id else "."
        return (f"{inc.severity.value.upper()} {rec.id} on {inc.service}: {state_word(rec)}. "
                f"Lead: {lead_name or 'not assigned'}. Open for {_dur(now - rec.created_at)}. "
                f"Alert: {inc.alertname}: {inc.summary or 'no summary'}.{tri}{nxt}")
    if audience == "managers":
        return (f"Incident on {inc.service} ({inc.severity.value} severity), open for {_dur(now - rec.created_at)}. "
                f"Status: {state_word(rec)}. Lead: {lead_name or 'not assigned yet'}. "
                f"Customer-facing impact is still being assessed.{nxt}")
    comps = [config.response.status_page.components[c].name for c in components_for(config, inc.service)]
    what = ", ".join(comps) if comps else "one of our services"
    if rec.status == "resolved":
        return f"The issue affecting {what} has been resolved. Thank you for your patience."
    return (f"We are investigating reduced performance affecting {what}. "
            f"We will post another update by {_clock(next_due)}." if next_due else
            f"We are investigating reduced performance affecting {what}.")
