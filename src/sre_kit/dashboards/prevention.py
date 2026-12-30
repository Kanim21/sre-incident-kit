"""Prevention: what can we catch before it ships?

Eight tiles over the folders the config allows (``scan.paths``):

* Workload basics, Resilience, Security, Terraform, Alerts and SLOs: findings of the
  built-in checks, merged with kube-linter, promtool and a Terraform scanner when those
  are installed (rendered Kustomize and Helm output included);
* Risky change: what changed between two Git versions of an allowed repository;
* Lessons: each postmortem action item and the check that now prevents a repeat;
* History: findings over time, new against existing, and suppressions.

Scanning is read-only: the scanned files are never changed. Scans run in a background
thread, one at a time. Every change (rescan, suppression, lesson link) is a POST behind
the dashboard guard and lands in the audit log.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from sre_kit import incidents as actions
from sre_kit import prevention as pv
from sre_kit.dashboards.base import ToolContext, tool_url
from sre_kit.stages import s5_prevent as s5

log = logging.getLogger("sre_kit.prevention")

STATE_TEXT = {"ready": "Ready", "needs_attention": "Needs attention", "done": "Done", "unknown": "Unknown",
              "not_connected": "Not connected"}
TILES = [("workload", "Workload basics"), ("resilience", "Resilience"), ("security", "Security"),
         ("terraform", "Terraform"), ("alerts", "Alerts and SLOs"), ("change", "Risky change"),
         ("lessons", "Lessons"), ("history", "History")]
CATEGORY_TILES = ("workload", "resilience", "security", "terraform", "alerts")
#: what a category looked at, from the scan inventory
INVENTORY = {"workload": ("workloads",), "resilience": ("workloads",), "security": ("workloads", "yaml_files"),
             "terraform": ("terraform_resources",), "alerts": ("alert_rules", "recording_rules")}
NOTHING = {"workload": "No Kubernetes workloads in the allowed folders",
           "resilience": "No Kubernetes workloads in the allowed folders",
           "security": "No Kubernetes manifests in the allowed folders",
           "terraform": "No Terraform resources in the allowed folders",
           "alerts": "No Prometheus rules in the allowed folders"}


def _tile(key: str, state: str, line: str, reason: str = "") -> dict[str, Any]:
    return {"key": key, "title": dict(TILES)[key], "state": state, "state_text": STATE_TEXT[state],
            "line": line, "reason": reason}


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


# --- shared state ------------------------------------------------------------------------------------

def scanner(ctx: ToolContext) -> pv.Scanner:
    with ctx.lock:
        for b in ctx.background:
            if isinstance(b, pv.Scanner):
                return b
        s = pv.Scanner(ctx.rt)
        ctx.background.append(s)
        return s


def _compare_cache(ctx: ToolContext) -> dict[str, Any]:
    with ctx.lock:
        for b in ctx.background:
            if isinstance(b, _LastCompare):
                return b.value
        c = _LastCompare()
        ctx.background.append(c)
        return c.value


class _LastCompare:
    """The last risky-change comparison made on this dashboard (kept in memory only)."""

    def __init__(self) -> None:
        self.value: dict[str, Any] = {}

    def stop(self) -> None:
        self.value.clear()


# --- the board -------------------------------------------------------------------------------------

def _findings(result: dict[str, Any] | None) -> list[dict[str, Any]]:
    out = []
    for t in (result or {}).get("targets", []):
        for f in t.findings:
            out.append({**f.as_dict(), "target": t.target, "new": f.fingerprint in t.new,
                        "rule_title": s5.RULES[f.rule].title if f.rule in s5.RULES else f.rule})
    out.sort(key=lambda f: (f["level"] != "critical", f["category"], f["file"], f["line"]))
    return out


def _unknowns(result: dict[str, Any] | None) -> list[dict[str, Any]]:
    return [{**u, "target": t.target} for t in (result or {}).get("targets", []) for u in t.report.unknowns]


def _inventory(result: dict[str, Any] | None) -> dict[str, int]:
    inv: dict[str, int] = {}
    for t in (result or {}).get("targets", []):
        for k, v in t.report.inventory.items():
            inv[k] = inv.get(k, 0) + v
    return inv


def _category_tile(key: str, d: dict[str, Any]) -> dict[str, Any]:
    if not d["targets_allowed"]:
        return _tile(key, "not_connected", "No folders to scan", "Set scan.paths in the config")
    if d["result"] is None:
        if d["scan"]["error"]:
            return _tile(key, "unknown", "Scan failed", d["scan"]["error"])
        return _tile(key, "unknown", "Scanning…" if d["scan"]["running"] else "Not scanned yet",
                     "Nothing is shown as passing until a scan finishes")
    fs = [f for f in d["findings"] if f["category"] == key]
    unk = [u for u in d["unknowns"] if u["category"] == key or (u["category"] == "render" and key != "terraform"
                                                                and key != "alerts")]
    if fs:
        crit = sum(f["level"] == "critical" for f in fs)
        new = sum(f["new"] for f in fs)
        line = _plural(len(fs), "finding") + (f", {crit} critical" if crit else "")
        reason = f"{fs[0]['resource']}: {fs[0]['message']}"
        if new:
            reason = f"{new} new. " + reason
        if unk:
            reason += f" Also {_plural(len(unk), 'thing')} not checked."
        return _tile(key, "needs_attention", line, reason)
    if unk:
        return _tile(key, "unknown", f"{_plural(len(unk), 'thing')} not checked", f"{unk[0]['what']}: {unk[0]['reason']}")
    seen = sum(d["inventory"].get(k, 0) for k in INVENTORY[key])
    if not seen:
        return _tile(key, "not_connected", "Nothing to check", NOTHING[key])
    what = {"terraform": "Terraform resource", "alerts": "rule"}.get(key, "workload")
    if key == "security" and not d["inventory"].get("workloads"):
        what, seen = "manifest file", d["inventory"].get("yaml_files", 0)
    sup = sum(1 for s in d["suppressed"] if s["category"] == key)
    return _tile(key, "done", "No findings", f"Checked {_plural(seen, what)}"
                 + (f"; {sup} suppressed" if sup else "") + f"; {d['tools_line']}")


def _change_tile(d: dict[str, Any]) -> dict[str, Any]:
    repos = d["change"]["repos"]
    last = d["change"]["last"]
    if last:
        n = len(last["changes"])
        if n:
            counts = ", ".join(f"{v} {pv.CHANGE_KINDS[k].split(' ')[0].lower()}" for k, v in sorted(last["counts"].items()))
            return _tile("change", "needs_attention", f"{_plural(n, 'risky change')}",
                         f"{last['base']} → {last['head']}: {counts}")
        return _tile("change", "done", "No risky changes", f"{last['base']} → {last['head']}: "
                     f"{_plural(last['files_changed'], 'file')} changed")
    if not repos:
        return _tile("change", "not_connected", "No Git repository allowed",
                     "Put a repository folder in scan.paths to compare versions")
    return _tile("change", "ready", "Compare two versions", f"{_plural(len(repos), 'repository')} allowed"
                 .replace("repositorys", "repositories"))


def _lessons_tile(d: dict[str, Any]) -> dict[str, Any]:
    ls = d["lessons"]
    if ls is None:
        return _tile("lessons", "unknown", "Couldn't read action items", d.get("lessons_error") or "")
    items = ls["items"]
    if not items:
        return _tile("lessons", "ready", "No action items yet", "Postmortem actions in 4 Learning appear here")
    open_ = ls["unlinked"]
    if open_:
        return _tile("lessons", "needs_attention", f"{len(open_)} of {len(items)} actions have no check",
                     f"Link “{open_[0]['title'][:80]}” to the check that prevents a repeat")
    firing = [i for i in items if i["firing_now"]]
    if firing:
        return _tile("lessons", "needs_attention", f"{_plural(len(firing), 'lesson')} repeating now",
                     f"{firing[0]['rule_title']} fires {firing[0]['firing_now']}×")
    return _tile("lessons", "done", f"All {len(items)} actions have a check", "None of them fires now")


def _history_tile(d: dict[str, Any]) -> dict[str, Any]:
    h = d["history"]
    active = [s for s in d["suppressions"] if s["state"] == "active"]
    expired = [s for s in d["suppressions"] if s["state"] == "expired"]
    sup = f"{len(active)} suppressed" + (f", {len(expired)} expired" if expired else "")
    if not h:
        return _tile("history", "unknown", "No scans recorded", "History starts with the first scan")
    latest: dict[str, dict[str, Any]] = {}
    for row in h:
        latest.setdefault(row["target"], row)
    new = sum(r["new"] or 0 for r in latest.values())
    fixed = sum(r["fixed"] or 0 for r in latest.values())
    total = sum(r["total"] for r in latest.values())
    if all(r["new"] is None for r in latest.values()):
        return _tile("history", "ready", f"{_plural(total, 'finding')}, first scan",
                     f"The first scan is the baseline; {sup}")
    state = "needs_attention" if new or expired else "done"
    return _tile("history", state, f"{new} new, {fixed} fixed", f"{_plural(total, 'finding')} now; {sup}")


BUILDERS = {"change": _change_tile, "lessons": _lessons_tile, "history": _history_tile}


def tiles(d: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for key, _ in TILES:
        try:
            out.append(_category_tile(key, d) if key in CATEGORY_TILES else BUILDERS[key](d))
        except Exception as exc:  # noqa: BLE001 - one broken tile stays visible as Unknown
            log.exception("prevention tile %s failed", key)
            out.append(_tile(key, "unknown", "Couldn't build this tile", f"{type(exc).__name__}"))
    return out


def _tools_line(tools: dict[str, dict[str, str]]) -> str:
    used = [k for k, v in tools.items() if v.get("status") == "used"]
    return ("also " + ", ".join(used)) if used else "built-in checks only"


def state(ctx: ToolContext) -> dict[str, Any]:
    rt = ctx.rt
    sc = scanner(ctx)
    with sc.lock:
        result, error, running, started = sc.last, sc.error, sc.running, sc.started_at
    allowed = [str(p) for p in pv.allowed_paths(rt)]
    findings = _findings(result)
    d: dict[str, Any] = {
        "targets_allowed": allowed,
        "result": result,
        "scan": {"running": running, "error": error, "started_at": started.isoformat() if started else None,
                 "at": result["at"] if result else None},
        "findings": findings,
        "unknowns": _unknowns(result),
        "inventory": _inventory(result),
        "suppressed": [{**h["finding"], "target": t.target, "suppression": h["suppression"]}
                       for t in (result or {}).get("targets", []) for h in t.suppressed],
        "tools": (result or {}).get("tools", {}),
    }
    d["tools_line"] = _tools_line(d["tools"])
    try:
        d["suppressions"] = pv.suppression_view(rt.store)
    except Exception as exc:  # noqa: BLE001
        d["suppressions"], d["suppressions_error"] = [], f"{type(exc).__name__}"
    try:
        d["history"] = pv.history(rt.store, allowed)
    except Exception as exc:  # noqa: BLE001
        d["history"], d["history_error"] = [], f"{type(exc).__name__}"
    try:
        d["lessons"] = pv.lessons(rt, [s5_finding(f) for f in findings])
    except Exception as exc:  # noqa: BLE001
        d["lessons"], d["lessons_error"] = None, f"{type(exc).__name__}: {exc}"
    try:
        repos = [str(p) for p in pv.git_repos(rt)]
    except Exception:  # noqa: BLE001
        repos = []
    d["change"] = {"repos": repos, "last": _compare_cache(ctx).get("last"),
                   "kinds": [{"kind": k, "title": v} for k, v in pv.CHANGE_KINDS.items()]}
    d["tiles"] = tiles(d)
    d["categories"] = s5.CATEGORIES
    d["targets"] = [{"target": t.target, "error": t.error, "previous_at": t.previous_at, "findings": len(t.findings),
                     "new": len(t.new), "suppressed": len(t.suppressed), "ignored": len(t.report.ignored),
                     "ignored_list": [{"rule": i["finding"].rule, "file": i["finding"].file,
                                       "line": i["finding"].line, "resource": i["finding"].resource,
                                       "reason": i["reason"]} for i in t.report.ignored]}
                    for t in (result or {}).get("targets", [])]
    d.pop("result")
    return d


def s5_finding(f: dict[str, Any]) -> s5.Finding:
    """A minimal Finding for counting (lessons need only the rule id)."""
    return s5.Finding(file=f["file"], line=f["line"], level=s5.Level[f["level"].upper()], rule=f["rule"],
                      resource=f["resource"], message=f["message"])


# --- request bodies ------------------------------------------------------------------------------

class ActorBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor: str = Field(default="", max_length=64)


class SuppressBody(ActorBody):
    fingerprint: str = Field(min_length=1, max_length=400)
    reason: str = Field(max_length=1000)
    expires: str = Field(max_length=10, pattern=r"^\d{4}-\d{2}-\d{2}$")


class LinkBody(ActorBody):
    action_id: int = Field(ge=1)
    #: empty removes the link
    rule: str = Field(default="", max_length=100)


class CompareBody(ActorBody):
    repo: str = Field(max_length=1000)
    base: str = Field(max_length=100)
    head: str = Field(max_length=100)


def _actor(body: ActorBody | None) -> str:
    return actions.actor_name(body.actor if body else None, "prevention dashboard")


def routes(ctx: ToolContext) -> APIRouter:
    r = APIRouter(prefix="/api")
    rt = ctx.rt

    def step(fn):  # noqa: ANN001, ANN202
        try:
            return fn()
        except pv.PreventionError as exc:
            raise HTTPException(409, str(exc)) from None

    @r.get("/prevention")
    def get_state(request: Request) -> dict[str, Any]:
        sc = scanner(ctx)
        if sc.last is None and not sc.running and sc.error is None:
            sc.start()
        out = state(ctx)
        out["learning_url"] = tool_url(ctx, request, "learning")
        nxt = ctx.spec.next
        from sre_kit.dashboards.tools import is_built

        out["next_url"] = tool_url(ctx, request, nxt) if nxt and is_built(nxt) else None
        return out

    @r.post("/prevention/scan")
    def rescan(body: ActorBody) -> dict[str, Any]:
        started = scanner(ctx).start()
        rt.store.audit("prevention.scan", "started" if started else "already running", actor=_actor(body))
        return {"started": started}

    @r.post("/prevention/suppress")
    def suppress(body: SuppressBody) -> dict[str, Any]:
        sc = scanner(ctx)
        known = {f["fingerprint"]: f for f in _findings(sc.last)}
        if body.fingerprint not in known:
            raise HTTPException(409, "that finding isn't in the latest scan; rescan and try again")
        sid = step(lambda: pv.add_suppression(rt, body.fingerprint, body.reason, body.expires, actor=_actor(body)))
        sc.start()
        return {"id": sid}

    @r.post("/prevention/suppressions/{sid}/revoke")
    def revoke(sid: int, body: ActorBody) -> dict[str, Any]:
        actor = _actor(body)
        if not rt.store.revoke_suppression(sid, actor=actor):
            raise HTTPException(409, "no active suppression with that id")
        rt.store.audit("prevention.revoke", "ok", actor=actor, suppression=sid)
        scanner(ctx).start()
        return {"revoked": sid}

    @r.post("/prevention/lessons")
    def link(body: LinkBody) -> dict[str, Any]:
        step(lambda: pv.link_lesson(rt, body.action_id, body.rule, actor=_actor(body)))
        return {"linked": body.action_id, "rule": body.rule or None}

    @r.post("/prevention/compare")
    def compare(body: CompareBody) -> dict[str, Any]:
        result = step(lambda: pv.risky_changes(rt, body.repo, body.base, body.head))
        _compare_cache(ctx)["last"] = result
        rt.store.audit("prevention.compare", "ok", actor=_actor(body), repo=result["repo"],
                       base=result["base_sha"], head=result["head_sha"])
        return result

    return r


def start(ctx: ToolContext) -> None:
    if ctx.demo:
        try:
            pv.demo_history_repo(ctx.rt)
        except Exception:  # noqa: BLE001 - the Risky change tile then shows no repository
            log.exception("couldn't build the demo history repository")
    scanner(ctx).start()


def stop(ctx: ToolContext) -> None:
    for b in ctx.background:
        if isinstance(b, (pv.Scanner, _LastCompare)):
            b.stop()


# --- coverage, progress and the overview ------------------------------------------------------------

CAPABILITIES = [
    ("workload", "Workload basics: resources, image tags, probes, timeouts"),
    ("resilience", "Resilience: replicas, disruption budgets, spread, rollouts"),
    ("security", "Security: privileged, host access, root, secrets, RBAC"),
    ("terraform", "Terraform: network rules, deletion protection, snapshots, encryption"),
    ("alerts", "Alerts and SLOs: PromQL, scraped jobs, runbooks, service labels"),
    ("render", "Render Kustomize and Helm"),
    ("external", "kube-linter, promtool and a Terraform scanner, merged"),
    ("change", "Risky change between two Git versions"),
    ("lessons", "Postmortem actions linked to checks"),
    ("history", "Findings over time and suppressions"),
]


def _connected(ctx: ToolContext, key: str) -> tuple[bool, str]:
    rt = ctx.rt
    if ctx.demo:
        return False, "demo data only (not a real connection)"
    allowed = pv.allowed_paths(rt)
    if key in ("workload", "resilience", "security", "terraform", "alerts", "history"):
        if not allowed:
            return False, "no folders in scan.paths"
        return True, f"{_plural(len(allowed), 'allowed folder')}"
    if key == "render":
        have = [t for t in ("kustomize", "helm") if pv.find_tool(t)]
        return (bool(have), ("installed: " + ", ".join(have)) if have else "neither kustomize nor helm is installed")
    if key == "external":
        have = [t for t in ("kube-linter", "promtool", *pv.TF_SCANNERS) if pv.find_tool(t)]
        if not rt.config.scan.external_tools:
            return False, "scan.external_tools is off"
        return (bool(have), ("installed: " + ", ".join(have)) if have else "none installed; built-in checks only")
    if key == "change":
        repos = pv.git_repos(rt)
        return (bool(repos), _plural(len(repos), "Git repository").replace("repositorys", "repositories")
                + " in scan.paths")
    if key == "lessons":
        n = len(rt.store.action_items())
        return (n > 0, f"{_plural(n, 'action item')} in the incident database")
    return True, ""


def coverage(ctx: ToolContext) -> list[dict[str, Any]]:
    proofs = ctx.rt.store.proofs("prevention")
    items = []
    for key, title in CAPABILITIES:
        try:
            connected, detail = _connected(ctx, key)
        except Exception as exc:  # noqa: BLE001
            connected, detail = False, f"couldn't check: {type(exc).__name__}"
        proof = proofs.get(key)
        items.append({"capability": title, "key": key, "built": True, "built_detail": "tile and API",
                      "connected": connected, "connected_detail": detail, "proven": proof is not None,
                      "proven_at": proof["proven_at"] if proof else None,
                      "proven_detail": proof["environment"] if proof else "never proven in the lab"})
    return items


def progress(ctx: ToolContext, rec: Any) -> dict[str, str]:
    """Where an incident stands in Prevention: are its postmortem actions linked to a check?"""
    items = ctx.rt.store.action_items(rec.id)
    if not items:
        return {"state": "ready", "text": "No action items yet"}
    links = ctx.rt.store.lesson_links()
    unlinked = [a for a in items if not (links.get(int(a["id"])) or {}).get("rule")]
    if unlinked:
        return {"state": "needs_attention",
                "text": f"{len(unlinked)} action{'s' if len(unlinked) > 1 else ''} with no check"}
    return {"state": "done", "text": f"All {len(items)} actions have a check"}


def overview(ctx: ToolContext) -> dict[str, Any]:
    rt = ctx.rt
    root = ctx.root or ""
    open_incidents = len([i for i in rt.store.list_incidents(limit=200) if i.status != "resolved"])
    allowed = [str(p) for p in pv.allowed_paths(rt)]
    if not allowed:
        return {"state": "not_connected", "state_text": STATE_TEXT["not_connected"], "attention": 0,
                "needs": "No folders to scan: set scan.paths", "next_action": None, "open_incidents": open_incidents}
    latest: dict[str, dict[str, Any]] = {}
    for row in pv.history(rt.store, allowed):
        latest.setdefault(row["target"], row)
    unlinked = pv.lessons(rt)["unlinked"]
    if not latest:
        st, needs, nxt = "unknown", "Not scanned yet", {"text": "Scan the allowed folders", "url": f"{root}/"}
        crit = 0
    else:
        crit = sum(r["critical"] for r in latest.values())
        total = sum(r["total"] for r in latest.values())
        new = sum(r["new"] or 0 for r in latest.values())
        parts = [f"{_plural(total, 'finding')}" + (f", {crit} critical" if crit else "")]
        if new:
            parts.append(f"{new} new")
        if unlinked:
            parts.append(f"{len(unlinked)} postmortem action{'s' if len(unlinked) > 1 else ''} with no check")
        needs = "; ".join(parts)
        if crit:
            st, nxt = "needs_attention", {"text": f"Fix {_plural(crit, 'critical finding')}", "url": f"{root}/"}
        elif unlinked:
            st, nxt = "needs_attention", {"text": "Link postmortem actions to checks", "url": f"{root}/?tile=lessons"}
        else:
            st, nxt = ("needs_attention" if total else "done"), None
    return {"state": st, "state_text": STATE_TEXT[st], "attention": crit + len(unlinked), "needs": needs,
            "next_action": nxt, "open_incidents": open_incidents}
