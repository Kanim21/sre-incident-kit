"""Stage 4 - Learn: the Blameless Postmortem Drafter.

Renders ``postmortem-<incident-id>.md`` from a saved evidence bundle and its
mitigation log. Every section is derived from recorded evidence; the optional LLM
paragraph is clearly labeled and only summarizes the same compact view. People are
never named: the operator recorded by Stage 3 is kept in the audit trail only.

Duration runs from the estimated onset to *measured* recovery (a recovery check that
saw the service healthy), never to when a rollback command ran. Error budget comes
from measured failed requests; anything that was not measured says "Needs your
input" instead of a guess. Writing never overwrites an existing file whose content
differs: the next free ``-vN`` name is used, so edits survive regeneration. ADRs get
the next free number in the ADR folder.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from sre_kit.llm import LLMClient
from sre_kit.models import EvidenceBundle, FailureClass, MitigationAction, Postmortem

NEEDS_INPUT = "**Needs your input**"
SLO_PERIOD_SECONDS = 30 * 24 * 3600
_ADR_FILE = re.compile(r"^(\d{4})-.*\.md$")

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
    """``postmortem-<incident-id>.md``: unique per incident, even on the same service and day."""
    return f"postmortem-{slugify(bundle.incident.id)}.md"


def next_adr_number(adr_dir: Path) -> int:
    """One more than the highest ``NNNN-*.md`` in ``adr_dir`` (1 when there are none)."""
    if not adr_dir.is_dir():
        return 1
    numbers = [int(m.group(1)) for p in adr_dir.iterdir() if (m := _ADR_FILE.match(p.name))]
    return max(numbers, default=0) + 1


def free_path(path: Path, content: str) -> Path:
    """``path`` if it is free or already holds exactly ``content``; otherwise the next ``-vN`` name."""
    if not path.exists() or path.read_text() == content:
        return path
    n = 2
    while True:
        candidate = path.with_name(f"{path.stem}-v{n}{path.suffix}")
        if not candidate.exists() or candidate.read_text() == content:
            return candidate
        n += 1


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
    events += [(c.timestamp, f"Change `{c.id}` made after symptoms began ({c.kind.value}): {c.diff_summary}")
               for c in bundle.later_changes]
    onset = bundle.measurements.onset_at if bundle.measurements else None
    if onset:
        events.append((onset, "Symptoms began (first sample over threshold)"))
    else:
        events.append((w.incident_start, "Analysis window begins (onset not measured)"))
    fired = ", ".join(s.name for s in bundle.signals if s.fired) or "none"
    events.append((inc.started_at, f"`{inc.alertname}` fired ({inc.severity.value}, {inc.burn_rate or '?'}x burn). Signals: {fired}"))
    events.append((bundle.generated_at, "Evidence bundle assembled and ranked by sre-kit triage"))
    for m in bundle.mitigations:
        if m.mode == "dry-run":  # kept in the JSON audit log, omitted from the timeline
            continue
        if m.mode == "recovery":
            events.append((m.recovered_at or m.timestamp, f"Recovery check: {m.recovery}"))
            continue
        events.append((m.timestamp, f"Mitigation {m.mode}: `{m.command or 'n/a'}`"))
    events.sort(key=lambda e: e[0])
    return ["| Time | Event |", "|---|---|", *[f"| {_t(ts)} | {_cell(text)} |" for ts, text in events]]


def _mitigated(bundle: EvidenceBundle) -> MitigationAction | None:
    return next((m for m in bundle.mitigations if m.mode == "executed"), None)


def recovered_at(bundle: EvidenceBundle) -> datetime | None:
    """When recovery was measured (a recovery check that saw the service healthy)."""
    seen = [m.recovered_at or m.timestamp for m in bundle.mitigations if m.mode == "recovery" and m.recovery == "Recovered"]
    if bundle.measurements and bundle.measurements.recovered_at:
        seen.append(bundle.measurements.recovered_at)
    return min(seen) if seen else None


def budget_from_measurements(bundle: EvidenceBundle, slo_target: float) -> float | None:
    """Percent of the 30-day error budget the measured failed requests used (None if not measured)."""
    m = bundle.measurements
    if not m or m.failed_requests is None or not m.baseline_rps:
        return None
    allowed = (1 - slo_target) * m.baseline_rps * SLO_PERIOD_SECONDS
    return m.failed_requests / allowed * 100 if allowed > 0 else None


def _impact(bundle: EvidenceBundle, slo_target: float = 0.999) -> list[str]:
    inc, m = bundle.incident, bundle.measurements
    onset = m.onset_at if m else None
    recovered = recovered_at(bundle)
    lines = [
        f"- **Service:** `{inc.service}` (namespace `{inc.namespace}`)",
        f"- **SLO:** {inc.slo or NEEDS_INPUT + ' (no slo label on the alert)'}",
        f"- **Alert:** `{inc.alertname}`, severity **{inc.severity.value}**"
        + (f" (burn rate alone would say {inc.computed_severity.value})"
           if inc.computed_severity and inc.computed_severity is not inc.severity else "")
        + f", burn rate **{inc.burn_rate or 'unknown'}x**"
        + (f" ({inc.long_window}/{inc.short_window} windows)" if inc.long_window else ""),
        f"- **Started:** {_t(onset) + ' (first sample over threshold)' if onset else NEEDS_INPUT + ' (onset was not measured)'}",
        f"- **Recovered:** {_t(recovered) + ' (measured)' if recovered else NEEDS_INPUT + ' (recovery was not measured)'}",
    ]
    if onset and recovered:
        lines.append(f"- **Duration:** {(recovered - onset).total_seconds() / 60:.0f} min (onset to measured recovery)")
    else:
        lines.append(f"- **Duration:** {NEEDS_INPUT} (needs both a measured onset and a measured recovery)")
    if m and m.failed_requests is not None:
        lines.append(f"- **Failed requests (analysis window, {m.window_minutes:.0f} min):** {m.failed_requests:.0f} "
                     f"of {m.total_requests:.0f} ({(m.error_ratio or 0) * 100:.1f}%)")
    else:
        lines.append(f"- **Failed requests:** {NEEDS_INPUT} (not measured)")
    budget = budget_from_measurements(bundle, slo_target)
    if budget is not None:
        lines.append(f"- **Error budget used:** {budget:.2f}% of the 30-day budget at {slo_target * 100:g}% "
                     f"(measured failed requests / allowed failures at baseline traffic)")
    else:
        lines.append(f"- **Error budget used:** {NEEDS_INPUT} (no measured error count)")
    if inc.summary:
        lines.append(f"- **Alert summary (untrusted alert text):** {_cell(inc.summary)}")
    return lines


def _contributing(bundle: EvidenceBundle) -> list[str]:
    lines = [f"**Verdict:** {bundle.verdict_text}", ""]
    lines += [f"- {_cell(r)}" for r in bundle.verdict_reasons]
    lines += ["", "**Signals** (deterministic checks)", "", "| Check | State | Baseline | Observed | Detail |", "|---|---|---|---|---|"]
    for s in bundle.signals:
        lines.append(f"| {s.name} | {s.state} | {s.baseline if s.baseline is not None else '-'} | "
                     f"{s.observed if s.observed is not None else '-'} | {_cell(s.detail)} |")
    lines += ["", "**Ranked candidate changes**", "", "| # | Change | Kind | Service | Min before alert | Score | Why |", "|---|---|---|---|---|---|---|"]
    for c in bundle.candidates[:5]:
        lines.append(f"| {c.rank} | `{c.change.id}` | {c.change.kind.value} | {c.change.service} | "
                     f"{c.minutes_before_alert:.0f} | {c.score:.2f} | {_cell('; '.join(c.reasons))} |")
    if not bundle.candidates:
        lines.append("| - | no change events in the lookback window | | | | | |")
    if bundle.later_changes:
        lines += ["", "**Changes made after symptoms began** (not ranked; they cannot have started this)", ""]
        lines += [f"- `{c.id}` at {_t(c.timestamp)} ({c.kind.value} on {c.service}): {_cell(c.diff_summary)}"
                  for c in bundle.later_changes]
    a = bundle.analysis
    if a:
        lines += [
            "",
            f"**Assessment** ({'LLM, ' + (a.model or '') if a.source == 'llm' else 'template'}): likely contributing change "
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
    inc, top = bundle.incident, bundle.likely
    worked.append(f"Multi-window burn-rate alert fired as a {inc.severity.value} at {_t(inc.started_at)}.")
    fired = [s for s in bundle.signals if s.fired]
    if fired:
        worked.append("Deterministic checks isolated the signal class: " + ", ".join(f"{s.name} ({s.detail})" for s in fired) + ".")
    else:
        didnt.append("No deterministic check fired; the failure mode is not covered by current signals.")
    if top and top.matched_class:
        worked.append(f"Correlator identified `{top.change.id}` as the likely contributing change (score {top.score:.2f}) "
                      "with a signal-class match.")
        lag = top.minutes_before_alert
        if lag > 5:
            didnt.append(f"Detection lagged the change by {lag:.0f} min; a change-scoped probe could catch this sooner.")
    elif bundle.candidates:
        didnt.append(f"{bundle.verdict_text}: no recorded change met the evidence bar.")
    else:
        didnt.append("No change markers were recorded in the lookback window.")
    if bundle.analysis and bundle.analysis.confidence == "low":
        didnt.append("Attribution confidence was low; responders could not rely on the ranking alone.")
    fixed = _mitigated(bundle)
    if fixed and recovered_at(bundle):
        worked.append(f"Guarded rollback executed with confirmation, and recovery was measured: `{fixed.command}`.")
    elif fixed:
        worked.append(f"Guarded rollback executed with confirmation: `{fixed.command}`.")
        didnt.append("Recovery after the rollback was not measured.")
    elif any(m.mode == "failed" for m in bundle.mitigations):
        didnt.append("Rollback command failed; see the mitigation log in the incident JSON.")
    elif any(m.mode == "unavailable" for m in bundle.mitigations):
        didnt.append("The culprit change had no automated rollback path.")
    else:
        didnt.append("No executed mitigation is recorded for this incident.")
    return worked, didnt


def _action_items(bundle: EvidenceBundle, adr_dir: str, adr_number: int) -> list[str]:
    fc = bundle.likely.matched_class if bundle.likely and bundle.likely.matched_class else FailureClass.UNKNOWN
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
    adr_number: int | None = None,
    slo_target: float = 0.999,
) -> Postmortem:
    """Render the postmortem Markdown for ``bundle`` (ADR number default: next free in ``adr_dir``)."""
    inc = bundle.incident
    adr_number = adr_number or next_adr_number(Path(adr_dir))
    worked, didnt = _went_well(bundle)
    likely = bundle.likely
    headline = (
        f"{inc.service} {likely.matched_class.value if likely.matched_class else 'unknown'} failure; "
        f"likely contributing change `{likely.change.id}`"
        if likely
        else f"{inc.service} SLO burn; {bundle.verdict_text.lower()}"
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
    md += ["## Timeline", "", *_timeline(bundle), "", "## Impact & Burn Rate", "", *_impact(bundle, slo_target), "",
           "## Contributing Factors", "", *_contributing(bundle), "", "## What Worked / What Didn't", "", "**What worked**", ""]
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
    adr_number: int | None = None,
    slo_target: float = 0.999,
) -> Path:
    """Render and write the postmortem; never overwrites a file with different content."""
    summary = llm.draft_summary(bundle) if llm else None
    pm = render_postmortem(bundle, llm_summary=summary, adr_dir=adr_dir, adr_number=adr_number, slo_target=slo_target)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = free_path(out_dir / pm.filename, pm.markdown)
    path.write_text(pm.markdown)
    return path
