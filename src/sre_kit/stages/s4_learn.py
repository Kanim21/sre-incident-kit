"""Stage 4 - Learn: the Blameless Postmortem Drafter.

Renders ``incident-YYYYMMDD-<service>.md`` from a saved evidence bundle and its
mitigation log. Every section is derived from recorded evidence; the optional LLM
paragraph is clearly labeled and only summarizes the same compact view. People are
never named: the operator recorded by Stage 3 is kept in the JSON audit trail only.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from sre_kit.llm import LLMClient
from sre_kit.models import EvidenceBundle, FailureClass, MitigationAction, Postmortem
from sre_kit.stages.s1_detect import budget_consumed_pct

#: Follow-up actions and ADR proposals per failure class.
ACTIONS: dict[FailureClass, tuple[list[str], str]] = {
    FailureClass.AUTH: (
        [
            "Rotate secrets with an overlap window: publish the new credential, dual-accept old+new, then retire the old one.",
            "Gate secret rotation behind a synthetic auth probe that blocks promotion on 401/403.",
            "Alert on 401/403 ratio per service, separate from the generic 5xx SLO.",
        ],
        "Secret rotation requires a dual-read window and an automated auth probe",
    ),
    FailureClass.EDGE: (
        [
            "Add a CI guardrail rejecting ingress/LB timeouts below the upstream p99 latency.",
            "Ship edge config (ingress, LB, gateway) through a canary path like application code.",
            "Alert on 502/503 at the edge separately from application 5xx.",
        ],
        "Edge timeout changes must be validated against upstream latency budgets",
    ),
    FailureClass.SATURATION: (
        [
            "Load-test resource-affecting changes (cache sizes, pools, heap) against current limits before merge.",
            "Alert when memory or CPU exceeds 90% of limit for 5 minutes without a matching traffic increase.",
            "Require explicit requests/limits review in PRs that change resource-sensitive settings.",
        ],
        "Resource-affecting changes require a limits review and pre-merge load test",
    ),
    FailureClass.CANARY: (
        [
            "Enable automated canary analysis that aborts on error-ratio divergence (> 3x stable).",
            "Keep canary weight at or below 10% until analysis passes.",
            "Ensure canary and stable metrics carry a 'track' label in every service.",
        ],
        "Progressive delivery requires automated canary analysis with auto-abort",
    ),
    FailureClass.UNKNOWN: (
        [
            "Instrument the missing signal class so the next occurrence is attributable.",
            "Ensure every production change emits a change marker (Argo CD, Terraform, flags).",
        ],
        "All production changes must emit correlated change markers",
    ),
}


def slugify(text: str) -> str:
    """Lowercase, hyphen-separated slug."""
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60]


def postmortem_filename(bundle: EvidenceBundle) -> str:
    """``incident-YYYYMMDD-<service>.md``."""
    return f"incident-{bundle.incident.started_at:%Y%m%d}-{slugify(bundle.incident.service)}.md"


def _t(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d %H:%M UTC")


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _timeline(bundle: EvidenceBundle) -> list[str]:
    inc, w = bundle.incident, bundle.windows
    events: list[tuple[datetime, str]] = [
        (c.change.timestamp, f"Change `{c.change.id}` ({c.change.kind.value}, {c.change.source}): {c.change.diff_summary}")
        for c in bundle.candidates
    ]
    events.append((w.incident_start, "Analysis window begins (estimated onset)"))
    fired = ", ".join(s.name for s in bundle.signals if s.fired) or "none"
    events.append((inc.started_at, f"`{inc.alertname}` fired ({inc.severity.value}, {inc.burn_rate or '?'}x burn). Signals: {fired}"))
    events.append((bundle.generated_at, "Evidence bundle assembled and ranked by sre-kit triage"))
    for m in bundle.mitigations:
        if m.mode == "dry-run":  # kept in the JSON audit log, omitted from the timeline
            continue
        events.append((m.timestamp, f"Mitigation {m.mode}: `{m.command or 'n/a'}`"))
    events.sort(key=lambda e: e[0])
    return ["| Time | Event |", "|---|---|", *[f"| {_t(ts)} | {_cell(text)} |" for ts, text in events]]


def _mitigated(bundle: EvidenceBundle) -> MitigationAction | None:
    return next((m for m in bundle.mitigations if m.mode == "executed"), None)


def _impact(bundle: EvidenceBundle) -> list[str]:
    inc, w = bundle.incident, bundle.windows
    fixed = _mitigated(bundle)
    end = fixed.timestamp if fixed and fixed.timestamp > w.incident_start else w.incident_end
    minutes = (end - w.incident_start).total_seconds() / 60
    budget = budget_consumed_pct(inc.burn_rate, minutes)
    lines = [
        f"- **Service:** `{inc.service}` (namespace `{inc.namespace}`)",
        f"- **SLO:** {inc.slo or 'n/a'}",
        f"- **Alert:** `{inc.alertname}`, severity **{inc.severity.value}**, burn rate **{inc.burn_rate or 'unknown'}x**"
        + (f" ({inc.long_window}/{inc.short_window} windows)" if inc.long_window else ""),
        f"- **Duration considered:** {minutes:.0f} min ({_t(w.incident_start)} to {_t(end)}"
        + (", ended by rollback)" if fixed else ", end of analysis window; mitigation not recorded)"),
    ]
    if budget is not None:
        lines.append(f"- **Estimated error budget consumed:** {budget:.2f}% of the 30-day budget (burn rate x duration)")
    if inc.summary:
        lines.append(f"- **Alert summary:** {inc.summary}")
    return lines


def _root_cause(bundle: EvidenceBundle) -> list[str]:
    lines = ["**Signals** (deterministic checks)", "", "| Check | Fired | Baseline | Observed | Detail |", "|---|---|---|---|---|"]
    for s in bundle.signals:
        lines.append(f"| {s.name} | {'yes' if s.fired else 'no'} | {s.baseline if s.baseline is not None else '-'} | "
                     f"{s.observed if s.observed is not None else '-'} | {_cell(s.detail)} |")
    lines += ["", "**Ranked candidate changes**", "", "| # | Change | Kind | Service | Min before alert | Score | Why |", "|---|---|---|---|---|---|---|"]
    for c in bundle.candidates[:5]:
        lines.append(f"| {c.rank} | `{c.change.id}` | {c.change.kind.value} | {c.change.service} | "
                     f"{c.minutes_before_alert:.0f} | {c.score:.2f} | {_cell('; '.join(c.reasons))} |")
    if not bundle.candidates:
        lines.append("| - | no change events in the lookback window | | | | | |")
    a = bundle.analysis
    if a:
        lines += [
            "",
            f"**Assessment** ({a.source}{', ' + a.model if a.model else ''}): most likely culprit "
            f"`{a.culprit_change_id or 'none identified'}`, failure class **{a.failure_class.value}**, confidence **{a.confidence}**.",
            "",
            f"> {a.confidence_rationale}",
            "",
            f"Verification command: `{a.next_verification_command}`",
        ]
        lines += [f"- Note: {n}" for n in a.notes]
    return lines


def _went_well(bundle: EvidenceBundle) -> tuple[list[str], list[str]]:
    worked, didnt = [], []
    inc, top = bundle.incident, bundle.top
    worked.append(f"Multi-window burn-rate alert fired as a {inc.severity.value} at {_t(inc.started_at)}.")
    fired = [s for s in bundle.signals if s.fired]
    if fired:
        worked.append("Deterministic checks isolated the signal class: " + ", ".join(f"{s.name} ({s.detail})" for s in fired) + ".")
    else:
        didnt.append("No deterministic check fired; the failure mode is not covered by current signals.")
    if top and top.matched_class:
        worked.append(f"Correlator ranked `{top.change.id}` #1 (score {top.score:.2f}) with a signal-class match.")
        lag = top.minutes_before_alert
        if lag > 5:
            didnt.append(f"Detection lagged the change by {lag:.0f} min; a change-scoped probe could catch this sooner.")
    elif top:
        didnt.append("Top-ranked change had no signal-class match; ranking relied on time proximity alone.")
    else:
        didnt.append("No change markers were recorded in the lookback window.")
    if bundle.analysis and bundle.analysis.confidence == "low":
        didnt.append("Attribution confidence was low; responders could not rely on the ranking alone.")
    fixed = _mitigated(bundle)
    if fixed:
        worked.append(f"Guarded rollback executed with confirmation: `{fixed.command}`.")
    elif any(m.mode == "failed" for m in bundle.mitigations):
        didnt.append("Rollback command failed; see the mitigation log in the incident JSON.")
    elif any(m.mode == "unavailable" for m in bundle.mitigations):
        didnt.append("The culprit change had no automated rollback path.")
    else:
        didnt.append("No executed mitigation is recorded in the incident file.")
    return worked, didnt


def _action_items(bundle: EvidenceBundle, adr_dir: str, adr_number: int) -> list[str]:
    fc = bundle.analysis.failure_class if bundle.analysis else FailureClass.UNKNOWN
    items, adr_title = ACTIONS[fc]
    adr_path = f"{adr_dir.rstrip('/')}/{adr_number:04d}-{slugify(adr_title)}.md"
    lines = ["| # | Action | Type | Owner | Status |", "|---|---|---|---|---|"]
    lines += [f"| {i} | {_cell(item)} | prevent | _team_ | open |" for i, item in enumerate(items, start=1)]
    lines += [
        f"| {len(items) + 1} | Write ADR-{adr_number:04d}: {adr_title} | decision | _team_ | proposed |",
        "",
        f"**ADR link:** [ADR-{adr_number:04d}: {adr_title}]({adr_path})",
        "",
        "ADR skeleton:",
        "",
        "```markdown",
        f"# ADR-{adr_number:04d}: {adr_title}",
        "Status: Proposed",
        f"Context: {bundle.incident.id}: {fc.value} failure on {bundle.incident.service}.",
        "Decision: <what we will do>",
        "Consequences: <trade-offs and follow-up>",
        "```",
    ]
    return lines


def render_postmortem(
    bundle: EvidenceBundle,
    *,
    llm_summary: str | None = None,
    adr_dir: str = "docs/adr",
    adr_number: int = 1,
) -> Postmortem:
    """Render the postmortem Markdown for ``bundle``."""
    inc = bundle.incident
    worked, didnt = _went_well(bundle)
    a = bundle.analysis
    headline = (
        f"{inc.service} {a.failure_class.value} failure, most likely caused by `{a.culprit_change_id}`"
        if a and a.culprit_change_id
        else f"{inc.service} SLO burn, cause unattributed"
    )
    md: list[str] = [
        f"# Postmortem: {inc.id}",
        "",
        f"_Blameless postmortem drafted by sre-incident-kit from recorded evidence on {_t(bundle.generated_at)}. "
        "Review every section before publishing._",
        "",
        f"**Summary:** {headline}.",
        "",
    ]
    if llm_summary:
        md += ["> **LLM-drafted narrative (verify against the evidence below):**", ">", f"> {llm_summary}", ""]
    md += ["## Timeline", "", *_timeline(bundle), "", "## Impact & Burn Rate", "", *_impact(bundle), "",
           "## Root Cause Evidence", "", *_root_cause(bundle), "", "## What Worked / What Didn't", "", "**What worked**", ""]
    md += [f"- {x}" for x in worked]
    md += ["", "**What didn't**", ""]
    md += [f"- {x}" for x in didnt]
    md += ["", "## Action Items / ADR", "", *_action_items(bundle, adr_dir, adr_number), ""]
    return Postmortem(incident_id=inc.id, filename=postmortem_filename(bundle), markdown="\n".join(md))


def write_postmortem(
    bundle: EvidenceBundle,
    out_dir: Path,
    *,
    llm: LLMClient | None = None,
    adr_dir: str = "docs/adr",
    adr_number: int = 1,
) -> Path:
    """Render and write the postmortem; returns the file path."""
    summary = llm.draft_summary(bundle) if llm else None
    pm = render_postmortem(bundle, llm_summary=summary, adr_dir=adr_dir, adr_number=adr_number)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / pm.filename
    path.write_text(pm.markdown)
    return path
