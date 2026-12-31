"""``sre-kit``: Typer CLI covering Stages 1-6.

Every stage accepts ``--demo`` to run on bundled fixtures with no external services;
demo mode uses its own database and never executes anything. Live state lives in the
SQLite incident store under ``--state-dir`` (default ``$SRE_KIT_HOME`` or ``./.sre-kit``).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.markup import escape as esc
from rich.panel import Panel
from rich.table import Table

from sre_kit.adapters.changes import (
    ArgoCDCollector,
    ChangeCollector,
    ChangeStore,
    GrafanaAnnotationsCollector,
    load_changes_file,
    sync,
)
from sre_kit import triage_actions
from sre_kit.demo import demo_alert
from sre_kit.incidents import ActionError
from sre_kit.llm import LLMClient
from sre_kit.models import EvidenceBundle, utcnow
from sre_kit.paths import fixtures_dir, state_dir
from sre_kit.runtime import Runtime, is_loopback
from sre_kit.stages.s1_detect import actionable, ingest_webhook, parse_webhook
from sre_kit.stages.s2_triage import TriageConfig
from sre_kit.stages.s3_mitigate import execution_argv, execution_blockers, plan_rollback, run_mitigation
from sre_kit.stages.s4_learn import write_postmortem
from sre_kit.stages.s5_prevent import Level, exit_code
from sre_kit.stages.s6_verify import run_gameday
from sre_kit.store import IncidentRecord
from sre_kit.triage_actions import parse_time, start_from_service

app = typer.Typer(help="AI-assisted SRE incident handling: detect, triage, mitigate, learn, prevent, verify.",
                  no_args_is_help=True, add_completion=False)
changes_app = typer.Typer(help="Manage the SQLite change-event store.", no_args_is_help=True)
app.add_typer(changes_app, name="changes")
console = Console()

DemoOpt = Annotated[bool, typer.Option("--demo", help="Use bundled fixtures and the demo database (never executes).")]
StateOpt = Annotated[Optional[Path], typer.Option("--state-dir", help="State directory [default: $SRE_KIT_HOME or ./.sre-kit]")]
ConfigOpt = Annotated[Optional[Path], typer.Option("--config", help="Config file [default: $SRE_KIT_CONFIG or ./sre-kit.yaml]")]
NoLLMOpt = Annotated[bool, typer.Option("--no-llm", help="Skip the LLM; use the template explanation.")]
PromOpt = Annotated[Optional[str], typer.Option("--prometheus-url", envvar="SRE_KIT_PROMETHEUS_URL",
                                                help="Prometheus / Thanos Query base URL (live mode).")]
ContextOpt = Annotated[int, typer.Option("--context-minutes", min=15, max=30, help="Incident window length.")]
IncidentOpt = Annotated[Optional[str], typer.Option(
    "--incident", help="Incident id, or an old incident JSON file (default with --demo: the demo incident).")]


def _die(msg: str, code: int = 2) -> None:
    console.print(f"[red]error:[/] {esc(msg)}")
    raise typer.Exit(code)


def _runtime(demo: bool, state: Path | None, config: Path | None = None, *, no_llm: bool = False,
             prometheus_url: str | None = None, need_metrics: bool = False) -> Runtime:
    from sre_kit.config import ConfigError

    try:
        rt = Runtime.open(demo=demo, state=state, config_path=config, no_llm=no_llm, prometheus_url=prometheus_url)
    except ConfigError as exc:
        _die(str(exc))
        raise
    if demo:
        console.print("[bold black on yellow] DEMO [/] fixture data, demo database; nothing can be executed")
    if need_metrics and not rt.metrics_configured:
        rt.close()
        _die("live mode needs --prometheus-url (or SRE_KIT_PROMETHEUS_URL, or prometheus.url in the config); or pass --demo")
    return rt


def _payload(path: Path | None, demo: bool) -> dict:
    if path:
        try:
            return json.loads(path.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            _die(f"cannot read {path}: {exc}")
    if demo:
        return demo_alert()
    _die("pass an Alertmanager webhook JSON file, or --demo")
    raise AssertionError  # unreachable


def _ensure_triaged(rt: Runtime, rec: IncidentRecord, cfg: TriageConfig | None = None) -> EvidenceBundle:
    bundle = rt.store.latest_evidence(rec.id)
    if bundle is None:
        console.print("[dim]no evidence yet; running triage first[/]")
        rt.triage(rec.id, cfg=cfg, actor="cli")
        bundle = rt.store.latest_evidence(rec.id)
    if bundle is None:
        _die(f"{rec.id}: triage produced no evidence ({rec.triage_error or 'see the timeline'})")
    assert bundle is not None
    return bundle


def _resolve_incident(rt: Runtime, ref: str | None) -> IncidentRecord:
    """An incident by id or old JSON file; in demo mode default to the demo incident."""
    if ref:
        rec = rt.store.find_incident(ref)
        if rec:
            return rec
        path = Path(ref)
        if path.is_file():
            try:
                bundle = EvidenceBundle.load(path)
            except ValueError as exc:
                _die(f"{path} is not an incident file: {exc}")
                raise
            rt.store.import_json_dir(path.parent)
            found = rt.store.find_incident(bundle.incident.id)
            if found:
                return found
        _die(f"incident not found: {ref}")
    if not rt.demo:
        _die("pass --incident ID, or --demo")
    ingest_webhook(demo_alert(), rt.store, config=rt.config)
    [inc] = actionable(parse_webhook(demo_alert(), config=rt.config))
    return rt.store.get_incident(inc.id)


def _print_bundle(bundle: EvidenceBundle, rec: IncidentRecord | None = None) -> None:
    inc = bundle.incident
    sev = inc.severity.value
    if inc.computed_severity and inc.computed_severity is not inc.severity:
        sev += f" (label; burn rate says {inc.computed_severity.value})"
    console.print(Panel.fit(
        f"[bold]{esc(inc.id)}[/]  service=[cyan]{esc(inc.service)}[/]  severity=[bold red]{esc(sev)}[/]  "
        f"burn={inc.burn_rate or '?'}x  alert={inc.started_at:%Y-%m-%d %H:%M}Z\n"
        f"baseline {bundle.windows.baseline_start:%H:%M}-{bundle.windows.baseline_end:%H:%M}Z, "
        f"incident {bundle.windows.incident_start:%H:%M}-{bundle.windows.incident_end:%H:%M}Z",
        title="Incident"))
    if bundle.triage_error:
        console.print(f"[bold yellow]Triage incomplete:[/] {esc(bundle.triage_error)}")
    sig = Table(title="Deterministic checks", show_lines=False)
    for col in ("check", "state", "baseline", "observed", "detail"):
        sig.add_column(col)
    style = {"fired": "[bold red]FIRED[/]", "quiet": "quiet", "unknown": "[yellow]UNKNOWN[/]"}
    for s in bundle.signals:
        sig.add_row(s.name, style[s.state], "-" if s.baseline is None else str(s.baseline),
                    "-" if s.observed is None else str(s.observed), esc(s.detail))
    console.print(sig)
    cand = Table(title="Ranked candidate changes")
    for col in ("#", "change", "kind", "service", "min before", "score", "why"):
        cand.add_column(col)
    for c in bundle.candidates:
        cand.add_row(str(c.rank), esc(c.change.id), c.change.kind.value, esc(c.change.service),
                     f"{c.minutes_before_alert:.0f}", f"{c.score:.2f}", esc("; ".join(c.reasons[1:])))
    console.print(cand)
    if bundle.later_changes:
        later = Table(title="Changes made after symptoms began (not ranked)")
        for col in ("time", "change", "kind", "service"):
            later.add_column(col)
        for c in bundle.later_changes:
            later.add_row(f"{c.timestamp:%H:%M}Z", esc(c.id), c.kind.value, esc(c.service))
        console.print(later)
    _print_triage_tiles(bundle)
    verdict = f"[bold]{bundle.verdict_text}[/]" + (f": [bold]{esc(bundle.likely_change_id)}[/]" if bundle.likely_change_id else "")
    verdict += "".join(f"\n- {esc(r)}" for r in bundle.verdict_reasons)
    vd = bundle.verdict_detail
    if vd:
        for title, items in (("Evidence for", vd.evidence_for), ("Evidence against", vd.evidence_against),
                             ("Couldn't check", vd.not_checked), ("Context", vd.context)):
            if items:
                verdict += f"\n[bold]{title}[/]" + "".join(f"\n  - {esc(i)}" for i in items)
        verdict += f"\n[bold]Confirm (read-only):[/] [green]{esc(vd.confirm_command)}[/]"
    console.print(Panel(verdict, title="Verdict (deterministic)"))
    a = bundle.analysis
    if a:
        label = f"LLM, {a.model}" if a.source == "llm" else "template"
        body = (f"failure class: [bold]{a.failure_class.value}[/]   confidence: [bold]{a.confidence}[/]\n"
                f"{esc(a.confidence_rationale)}\n\nverify (read-only): [green]{esc(a.next_verification_command)}[/]")
        body += "".join(f"\n[yellow]note:[/] {esc(n)}" for n in a.notes)
        console.print(Panel(body, title=f"Explanation ({label})"))


def _print_triage_tiles(bundle: EvidenceBundle) -> None:
    """Symptom, onset, scope, dependencies, load, logs and traces, past incidents, rule-outs, findings."""
    word = {"fired": "[bold red]fired[/]", "quiet": "quiet", "unknown": "[yellow]unknown[/]"}
    if bundle.symptom:
        t = Table(title=f"Symptom: {esc(bundle.symptom.headline)}")
        for col in ("group", "state", "detail"):
            t.add_column(col)
        for g in bundle.symptom.groups:
            t.add_row(g.title, word[g.state], esc(g.detail))
        console.print(t)
    if bundle.onset:
        how = "from the data" if bundle.onset.method == "data" else "[yellow]assumed[/]"
        console.print(f"[bold]Onset[/] {bundle.onset.at:%H:%M}Z ({how}): {esc(bundle.onset.detail)}")
    for d in bundle.scope:
        if d.state != "known":
            console.print(f"[bold]Scope {d.dimension}[/]: [yellow]{d.state.replace('_', ' ')}[/] {esc(d.reason)}")
            continue
        hit = ", ".join(esc(v.value) for v in d.affected) or "none"
        ok = ", ".join(esc(v.value) for v in d.unaffected) or "none"
        console.print(f"[bold]Scope {d.dimension}[/]: affected {hit}; not affected {ok}")
    if bundle.dependencies:
        console.print(f"[bold]Dependencies[/]: {esc(bundle.dependencies.detail)}")
    if bundle.capacity:
        console.print(f"[bold]Load and capacity[/]: {esc(bundle.capacity.detail)}")
    for name, ev in (("Logs", bundle.logs), ("Traces", bundle.traces)):
        console.print(f"[bold]{name}[/]: " + (esc(f"{ev.state}: {ev.reason}") if ev else "[yellow]not connected[/]"))
    if bundle.logs:
        for pat in [p for p in bundle.logs.patterns if p.baseline_count == 0][:3]:
            console.print(f"  new pattern x{pat.count}: {esc(pat.example)}")
    for past in bundle.past_incidents:
        console.print(f"[bold]Past incident[/] {esc(past.incident_id)} ({past.similarity:.2f}, "
                      f"{esc(', '.join(past.matched))}): fixed by {esc(past.fix)}")
    if bundle.symptom and not bundle.past_incidents:
        console.print("[bold]Past incidents[/]: no similar earlier incident")
    for r in bundle.ruled_out:
        console.print(f"[bold]Ruled out[/] {esc(r.change_id)} by {esc(r.by)}: {esc(r.reason)}")
    for f in bundle.findings:
        console.print(f"[bold]Finding[/] ({f.stance}) by {esc(f.by)}: {esc(f.text)}")


@app.command()
def detect(
    payload: Annotated[Optional[Path], typer.Argument(help="Alertmanager webhook JSON file.")] = None,
    demo: DemoOpt = False,
    state_dir_: StateOpt = None,
    config: ConfigOpt = None,
    no_llm: NoLLMOpt = False,
    prometheus_url: PromOpt = None,
    context_minutes: ContextOpt = 20,
) -> None:
    """Stage 1: save the alerts in a webhook, then triage new page/ticket incidents."""
    data = _payload(payload, demo)
    with _runtime(demo, state_dir_, config, no_llm=no_llm, prometheus_url=prometheus_url) as rt:
        try:
            result = ingest_webhook(data, rt.store, config=rt.config)
        except ValueError as exc:
            _die(f"invalid Alertmanager payload: {exc}")
        table = Table(title="Alertmanager webhook")
        for col in ("incident", "service", "severity", "burn rate", "started"):
            table.add_column(col)
        for i in result.created:
            table.add_row(esc(i.id), esc(i.service), i.severity.value, f"{i.burn_rate or '?'}x", f"{i.started_at:%Y-%m-%d %H:%M}Z")
        console.print(table)
        for inc_id in sorted(set(result.updated)):
            console.print(f"repeat or attached alert: updated [bold]{esc(inc_id)}[/] (history kept, not re-triaged)")
        for inc_id in result.resolved:
            console.print(f"alert resolved for [bold]{esc(inc_id)}[/]; the incident stays open until a person resolves it")
        for note in result.skipped:
            console.print(f"[dim]skipped: {esc(note)}[/]")
        if not result.created:
            console.print("no new page/ticket incidents; nothing to triage")
            return
        if not rt.metrics_configured:
            console.print("[yellow]Prometheus is not configured: incidents are saved, triage will show Unknown[/]")
        for inc in actionable(result.created):
            bundle = rt.triage(inc.id, cfg=TriageConfig(context_minutes=context_minutes), actor="cli")
            rec = rt.store.get_incident(inc.id)
            if bundle is None or rec.triage_status == "incomplete":
                console.print(f"[yellow]Triage incomplete[/] for {esc(inc.id)}: {esc(rec.triage_error or '')} "
                              f"(retry: sre-kit triage --incident {esc(inc.id)})")
            else:
                likely = f" [bold]{esc(bundle.likely_change_id)}[/]" if bundle.likely_change_id else ""
                console.print(f"[green]triaged[/] {esc(inc.id)}: {bundle.verdict_text}{likely}")


@app.command()
def triage(
    alert: Annotated[Optional[Path], typer.Option("--alert", help="Alertmanager webhook JSON file.")] = None,
    incident: IncidentOpt = None,
    demo: DemoOpt = False,
    state_dir_: StateOpt = None,
    config: ConfigOpt = None,
    no_llm: NoLLMOpt = False,
    prometheus_url: PromOpt = None,
    context_minutes: ContextOpt = 20,
    as_json: Annotated[bool, typer.Option("--json", help="Print the evidence bundle as JSON.")] = False,
    service: Annotated[Optional[str], typer.Option("--service", help="Start from a service and --at time (no alert).")] = None,
    at: Annotated[Optional[str], typer.Option("--at", help="When it went wrong, ISO 8601 (with --service; default now).")] = None,
    rule_out: Annotated[Optional[list[str]], typer.Option("--rule-out", help="Rule out this change id (repeatable; needs --reason).")] = None,
    restore: Annotated[Optional[list[str]], typer.Option("--restore", help="Put a ruled-out change back among the suspects.")] = None,
    reason: Annotated[Optional[str], typer.Option("--reason", help="Why the --rule-out changes are ruled out.")] = None,
    finding: Annotated[Optional[list[str]], typer.Option("--finding", help="Add a finding (repeatable); never changes a score.")] = None,
    stance: Annotated[str, typer.Option("--stance", help="Findings: supports, contradicts or context.")] = "context",
    about: Annotated[Optional[str], typer.Option("--about", help="Findings: the change id they are about.")] = None,
    actor: Annotated[str, typer.Option("--as", help="Your name, for rule-outs and findings.")] = "cli",
) -> None:
    """Stage 2: correlate signals with change markers; name a likely change only when the evidence supports it.

    Start from an alert file (--alert), a saved incident (--incident) or a service and a
    time (--service, --at). Rule out suspects and add findings, then it reruns.
    """
    if sum(x is not None for x in (alert, incident, service)) > 1:
        _die("pass only one of --alert, --incident and --service")
    if rule_out and not reason:
        _die("--rule-out needs --reason")
    with _runtime(demo, state_dir_, config, no_llm=no_llm, prometheus_url=prometheus_url, need_metrics=True) as rt:
        if service is not None:
            try:
                when = parse_time(at) if at else utcnow()
                rec = start_from_service(rt.store, rt.config, service=service, at=when, actor=actor)
            except ActionError as exc:
                _die(str(exc))
                raise
            console.print(f"opened [bold]{esc(rec.id)}[/] for {esc(rec.service)} at {when:%Y-%m-%d %H:%M}Z")
        elif at is not None:
            _die("--at goes with --service")
        elif alert is not None:
            data = _payload(alert, demo)
            ingest_webhook(data, rt.store, config=rt.config)
            incidents = actionable(parse_webhook(data, config=rt.config))
            if not incidents:
                _die("no page/ticket incident in the payload", 1)
            rec = rt.store.find_incident(incidents[0].id) or rt.store.get_incident(
                (rt.store.get_alert(incidents[0].fingerprint or "") or _die("alert not saved")).incident_id)  # type: ignore[union-attr]
        else:
            rec = _resolve_incident(rt, incident)
        if rule_out or restore or finding:
            if rt.store.latest_evidence(rec.id) is None:
                rt.triage(rec.id, cfg=TriageConfig(context_minutes=context_minutes), actor=actor, llm=False)
            try:
                for cid in restore or []:
                    triage_actions.restore(rt.store, rec.id, cid, actor=actor)
                for cid in rule_out or []:
                    triage_actions.rule_out(rt.store, rec.id, cid, reason or "", actor=actor)
                for text in finding or []:
                    triage_actions.add_finding(rt.store, rec.id, text, actor=actor, stance=stance, change_id=about)
            except ActionError as exc:
                _die(str(exc))
        bundle = rt.triage(rec.id, cfg=TriageConfig(context_minutes=context_minutes), actor=actor)
        if bundle is None:
            _die(f"{rec.id}: triage incomplete: {rt.store.get_incident(rec.id).triage_error}", 1)
        assert bundle is not None
        if as_json:
            print(bundle.model_dump_json(indent=2))
            return
        _print_bundle(bundle)
        console.print(f"evidence #{bundle.evidence_id} saved for [bold]{esc(rec.id)}[/] in {rt.store.path}")


@app.command()
def mitigate(
    incident: IncidentOpt = None,
    demo: DemoOpt = False,
    state_dir_: StateOpt = None,
    config: ConfigOpt = None,
    change: Annotated[Optional[str], typer.Option("--change", help="Roll back this change id instead of the likely change.")] = None,
    execute: Annotated[bool, typer.Option("--execute", help="Run the command (needs execution.enabled and a [y/N] answer).")] = False,
) -> None:
    """Stage 3: map the likely change to an allowed rollback command. Dry-run unless --execute and confirmed."""
    with _runtime(demo, state_dir_, config) as rt:
        rec = _resolve_incident(rt, incident)
        bundle = _ensure_triaged(rt, rec)
        plan = plan_rollback(bundle, change, config=rt.config)
        if plan.change:
            console.print(f"target: [bold]{esc(plan.change.id)}[/] ({plan.change.kind.value} on {esc(plan.change.service)}): "
                          f"{esc(plan.change.diff_summary)}")

        def confirm(command: str) -> bool:
            if not sys.stdin.isatty():
                console.print("[yellow]stdin is not a terminal; refusing to execute without interactive confirmation[/]")
                return False
            console.print(f"about to run: [bold red]{esc(command)}[/]")
            try:
                return typer.confirm("Execute this rollback?", default=False)
            except (typer.Abort, EOFError, KeyboardInterrupt):  # Ctrl-C / EOF at the prompt == "no"
                return False

        action = run_mitigation(bundle, plan, execute=execute, confirm=confirm, store=rt.store, config=rt.config,
                                demo=rt.demo)
        if action.mode == "unavailable":
            console.print(f"[yellow]no automated rollback:[/] {esc(plan.reason)}")
            if plan.copy_only:
                console.print(Panel(esc(plan.copy_only), title="Copy only (not an allowed command; will not run)"))
        elif action.mode == "dry-run":
            argv = execution_argv(plan.argv, rt.config)
            console.print(Panel(f"[bold]{esc(str(plan.command))}[/]\n{esc(plan.reason)}\n\nwould execute as: "
                                f"{esc(' '.join(argv))}", title="DRY RUN: would run"))
            blockers = execution_blockers(rt.config, demo=rt.demo, command=plan.command)
            if blockers:
                console.print("execution is not possible here: " + esc("; ".join(blockers)))
            else:
                console.print("re-run with [bold]--execute[/] to run it (you will be asked to confirm)")
        elif action.mode == "refused":
            console.print(f"[yellow]refused; nothing was run:[/] {esc(action.output or '')}")
        elif action.mode == "declined":
            console.print("[yellow]declined; nothing was run[/]")
        else:
            color = "green" if action.mode == "executed" else "red"
            console.print(f"[{color}]{action.mode}[/] (exit {action.exit_code})\n{esc(action.output or '')}")
        console.print(f"logged [bold]{action.mode}[/] for {esc(rec.id)}")
        if action.mode == "failed":
            raise typer.Exit(1)


@app.command()
def postmortem(
    incident: IncidentOpt = None,
    demo: DemoOpt = False,
    state_dir_: StateOpt = None,
    config: ConfigOpt = None,
    out: Annotated[Path, typer.Option("--out", help="Output directory.")] = Path("postmortems"),
    llm_summary: Annotated[bool, typer.Option("--llm-summary", help="Add a labeled LLM-drafted narrative paragraph.")] = False,
    adr_dir: Annotated[str, typer.Option("--adr-dir", help="Where ADRs live (for the link and numbering).")] = "docs/adr",
    adr_number: Annotated[Optional[int], typer.Option("--adr-number", min=1, help="[default: next free number]")] = None,
) -> None:
    """Stage 4: draft a blameless postmortem. Never overwrites an edited file (writes -vN instead)."""
    with _runtime(demo, state_dir_, config) as rt:
        rec = _resolve_incident(rt, incident)
        bundle = _ensure_triaged(rt, rec)
        svc = rt.config.service(bundle.incident.service)
        llm = rt.llm() if llm_summary else None
        path = write_postmortem(bundle, out, llm=llm, adr_dir=adr_dir, adr_number=adr_number,
                                slo_target=svc.slo_target if svc else 0.999)
        version = rt.store.save_postmortem(rec.id, path.read_text(), title=f"Postmortem: {rec.id}",
                                           incident_id=rec.id, author="cli")
        console.print(f"[green]postmortem written:[/] {esc(str(path))} (saved as version {version} in the store)")


@app.command()
def check(
    path: Annotated[Optional[Path], typer.Argument(help="File or directory to scan.")] = None,
    demo: DemoOpt = False,
    fmt: Annotated[str, typer.Option("--format", help="table | github | json")] = "table",
    fail_on: Annotated[str, typer.Option("--fail-on", help="critical | warning")] = "critical",
    baseline: Annotated[Optional[Path], typer.Option(
        "--baseline", help="JSON from an earlier `check --format json`: findings in it are 'existing'.")] = None,
    new_only: Annotated[bool, typer.Option("--new-only", help="Fail only on findings not in --baseline.")] = False,
    no_tools: Annotated[bool, typer.Option("--no-tools", help="Built-in checks only (no kustomize, helm, "
                                           "kube-linter, promtool or Terraform scanner).")] = False,
    config: ConfigOpt = None,
) -> None:
    """Stage 5: pre-merge guardrails for K8s YAML, Terraform and alert rules. Exits 1 on findings.

    Never changes the scanned files. With scan.paths set in the config, only those folders may be scanned.
    """
    from sre_kit import prevention as pv
    from sre_kit.config import ConfigError, load_config
    from sre_kit.demo import demo_config

    target = path or (fixtures_dir() / "sample_manifests" if demo else None)
    if target is None or not target.exists():
        _die("pass a path to scan, or --demo")
    if fail_on not in {"critical", "warning"} or fmt not in {"table", "github", "json"}:
        _die("--format must be table|github|json and --fail-on critical|warning")
    if new_only and baseline is None:
        _die("--new-only needs --baseline FILE (the JSON of an earlier `sre-kit check --format json`)")
    try:
        cfg = demo_config() if demo else load_config(config)
    except ConfigError as exc:
        _die(str(exc))
    allowed = [Path(os.path.expanduser(p)).resolve() for p in cfg.scan.paths]
    if not demo and allowed and not pv.inside(target, allowed):
        _die(f"{target} is outside the folders scan.paths allows: " + ", ".join(str(a) for a in allowed))
    known: set[str] | None = None
    if baseline is not None:
        try:
            if baseline.stat().st_size > 50 * 1024 * 1024:
                _die("--baseline file is larger than 50 MB")
            data = json.loads(baseline.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            _die(f"can't read --baseline: {type(exc).__name__}")
        rows = data.get("findings", []) if isinstance(data, dict) else data
        if not isinstance(rows, list):
            _die("--baseline must be the JSON output of `sre-kit check --format json`")
        known = {str(r["fingerprint"]) for r in rows if isinstance(r, dict) and r.get("fingerprint")}
    tools = pv.Tools.discover(enabled=cfg.scan.external_tools and not no_tools and not demo,
                              timeout=cfg.scan.tool_timeout_seconds)
    try:
        report = pv.scan_target(target, opts=pv.options(cfg), tools=tools)
    finally:
        tools.close()
    findings = report.findings
    is_new = {f.fingerprint: known is None or f.fingerprint not in known for f in findings}
    failing = [f for f in findings if is_new[f.fingerprint]] if new_only else findings
    if fmt == "github":
        for f in failing:
            print(f.github())
        for u in report.unknowns:
            print(f"::notice title=Unknown ({u['category']})::{u['what']}: {u['reason']}".replace("\n", " "))
    elif fmt == "json":
        print(json.dumps([{**f.as_dict(), "new": is_new[f.fingerprint]} for f in findings], indent=2))
    else:
        table = Table(title=f"Guardrail findings: {target}")
        cols = ["level", "file:line", "rule", "resource", "message"] + (["new"] if known is not None else [])
        for col in cols:
            table.add_column(col)
        for f in findings:
            color = "red" if f.level is Level.CRITICAL else "yellow"
            row = [f"[{color}]{f.level.name.lower()}[/]", esc(f"{f.file}:{f.line}"), esc(f.rule), esc(f.resource),
                   esc(f.message)]
            table.add_row(*row, *(["new" if is_new[f.fingerprint] else "existing"] if known is not None else []))
        console.print(table if findings else "[green]no findings[/]")
        crit = sum(f.level is Level.CRITICAL for f in findings)
        line = f"{crit} critical, {len(findings) - crit} warning"
        if known is not None:
            line += f"; {sum(is_new.values())} new against the baseline"
        if report.ignored:
            line += f"; {len(report.ignored)} excepted by ignore-check annotations"
        console.print(line)
        for u in report.unknowns:
            console.print(f"[magenta]Unknown[/] ({esc(u['category'])}) {esc(u['what'])}: {esc(u['reason'])}")
        used = [k for k, v in tools.status.items() if v["status"] == "used"]
        console.print("tools used: " + (", ".join(used) if used else "built-in checks only"))
    raise typer.Exit(exit_code(failing, Level[fail_on.upper()]))


@app.command()
def gameday(
    scenario: Annotated[Optional[list[str]], typer.Option("--scenario", help="Run only these scenario keys.")] = None,
    use_llm: Annotated[bool, typer.Option("--llm", help="Also run the LLM analysis (ranking stays deterministic).")] = False,
    state_dir_: StateOpt = None,
    record: Annotated[bool, typer.Option("--record/--no-record", help="Save results for the Verification scorecard.")] = True,
) -> None:
    """Stage 6: replay synthetic failures through Stages 1-3 and print a scorecard."""
    import time
    import uuid

    started = time.monotonic()
    try:
        results = run_gameday(scenario, llm=LLMClient() if use_llm else None)
    except ValueError as exc:
        _die(str(exc))
    if record:
        from sre_kit.store import IncidentStore

        per = (time.monotonic() - started) * 1000 / max(1, len(results))
        batch = f"cli-{utcnow():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:6]}"
        with IncidentStore(state_dir(state_dir_) / "incidents.db") as store:
            for r in results:
                store.save_gameday_run(batch, r.scenario.key, category=r.scenario.group, mode="replay",
                                       passed=r.passed, duration_ms=per,
                                       data={"expected": r.scenario.expected_culprit, "likely_change": r.ranked_first,
                                             "class": r.failure_class.value if r.failure_class else None,
                                             "command": r.command, "errors": r.errors,
                                             "stages": {"detect": r.s1_ok, "triage": r.s2_ok, "mitigate": r.s3_ok}})
    table = Table(title="GameDay scorecard (logic replay on synthetic data, not a live lab)")
    for col in ("scenario", "expected", "likely change", "class", "S1 detect", "S2 triage", "S3 rollback", "result"):
        table.add_column(col)
    ok = lambda b: "[green]pass[/]" if b else "[red]FAIL[/]"  # noqa: E731
    for r in results:
        table.add_row(r.scenario.title, r.scenario.expected_culprit or "nothing to blame", r.ranked_first or "-",
                      r.failure_class.value if r.failure_class else "-", ok(r.s1_ok), ok(r.s2_ok), ok(r.s3_ok),
                      "[bold green]PASS[/]" if r.passed else "[bold red]FAIL[/]")
    console.print(table)
    for r in results:
        for e in r.errors:
            console.print(f"[red]{r.scenario.key}:[/] {esc(e)}")
    passed = sum(r.passed for r in results)
    console.print(f"{passed}/{len(results)} scenarios passed")
    raise typer.Exit(0 if passed == len(results) else 1)


@app.command()
def serve(
    host: Annotated[str, typer.Option()] = "127.0.0.1",
    port: Annotated[int, typer.Option()] = 8080,
    demo: DemoOpt = False,
    no_llm: NoLLMOpt = False,
    poll: Annotated[bool, typer.Option("--poll/--no-poll", help="Also poll every signal on poll.interval_seconds.")] = True,
) -> None:
    """Run the Alertmanager webhook receiver (POST /webhook/alertmanager, POST /webhook/argocd).

    Refuses to listen beyond localhost unless a webhook token is set.
    """
    import uvicorn

    from sre_kit.config import ConfigError, load_config

    if not is_loopback(host):
        try:
            token = load_config().server.webhook_token()
        except ConfigError as exc:
            _die(str(exc))
            raise
        if not token:
            _die(f"refusing to listen on {host}: set SRE_KIT_WEBHOOK_TOKEN first (only localhost is allowed without a token)")
    if demo:
        os.environ["SRE_KIT_DEMO"] = "1"
    if no_llm:
        os.environ["SRE_KIT_NO_LLM"] = "1"
    poller = None
    if poll:
        from sre_kit.poller import Poller

        with _runtime(demo, None) as rt:
            interval = rt.config.poll.interval_seconds
            enabled = rt.config.poll.enabled
        if enabled:
            poller = Poller(lambda: Runtime.open(demo=demo, no_llm=no_llm), interval)
            poller.start()
            console.print(f"polling signals every {interval}s")
    try:
        uvicorn.run("sre_kit.api:app", host=host, port=port)
    finally:
        if poller:
            poller.stop()


@app.command()
def ui(
    tool: Annotated[Optional[str], typer.Argument(
        help="Leave out to open the Incident Console with every tool. Or name one tool to run it alone: "
             "detection, triage, mitigation, learning, prevention, verification, response.")] = None,
    demo: DemoOpt = False,
    host: Annotated[str, typer.Option(help="Address to listen on (beyond localhost needs $SRE_KIT_DASHBOARD_TOKEN).")] = "127.0.0.1",
    port: Annotated[Optional[int], typer.Option(help="Port (default: 8000 for the console, 8001-8007 for one tool).")] = None,
    state: StateOpt = None,
    config: ConfigOpt = None,
    no_llm: NoLLMOpt = False,
    allow_host: Annotated[Optional[list[str]], typer.Option(
        "--allow-host", help="One exact host name the dashboard may answer to, such as the address Killercoda "
                             "shows for a port (repeatable; never a wildcard). Always needs the dashboard token.")] = None,
) -> None:
    """Open the Incident Console at http://localhost:8000, or run one tool alone on its own port."""
    import uvicorn

    from sre_kit.dashboards import APPS, BY_KEY, CONSOLE, build_app, build_console

    if tool is not None and tool not in BY_KEY:
        _die(f"unknown tool {tool!r}: choose from {', '.join(BY_KEY)}, or leave it out for the console")
    if tool is not None and tool not in APPS:
        _die(f"{BY_KEY[tool].label} is not built yet. Built: {', '.join(APPS)}")
    from sre_kit.dashboards.security import allowed_host

    named: list[str] = []
    for h in allow_host or []:
        try:
            named.append(allowed_host(h))
        except ValueError as e:
            _die(f"--allow-host: {e}")
    rt = _runtime(demo, state, config, no_llm=no_llm)
    server = rt.config.server
    token, hook = server.dashboard_token(), server.webhook_token()
    if named and not token:
        _die(f"--allow-host needs ${server.dashboard_token_env}: addresses like Killercoda's are not password "
             "protected, so the dashboard token is always required with them")
    server.allowed_hosts = [*server.allowed_hosts, *named]
    if token and hook and token == hook:
        _die(f"${server.dashboard_token_env} must differ from the webhook token")
    if not is_loopback(host) and not token:
        _die(f"refusing to listen on {host}: set ${server.dashboard_token_env} first "
             "(only localhost is allowed without a dashboard token)")
    spec = BY_KEY[tool] if tool else CONSOLE
    port = port or spec.port
    app_ = build_app(tool, rt, host) if tool else build_console(rt, host)
    shown = "localhost" if host in ("127.0.0.1", "::1", "localhost") else (f"[{host}]" if ":" in host else host)
    console.print(f"[bold]{esc(spec.label)}[/] on http://{shown}:{port}/"
                  + ("  [bold black on yellow] DEMO [/]" if demo else "")
                  + ("  (log in with the dashboard token)" if token else ""))
    if tool:
        console.print("Running alone. Open every tool together with: sre-kit ui")
    try:
        uvicorn.run(app_, host=host, port=port, log_level="warning")
    finally:
        rt.close()


_STATE_STYLE = {"firing": "bold red", "warning": "yellow", "healthy": "green", "unknown": "magenta",
                "not_configured": "dim"}
_STATE_ICON = {"firing": "✖", "warning": "▲", "healthy": "✔", "unknown": "?", "not_configured": "–"}


def _state(state: str) -> str:
    from sre_kit.signals import STATE_TEXT

    return f"[{_STATE_STYLE[state]}]{_STATE_ICON[state]} {STATE_TEXT[state]}[/]"


@app.command()
def signals(
    demo: DemoOpt = False,
    state_dir_: StateOpt = None,
    config: ConfigOpt = None,
    show_all: Annotated[bool, typer.Option("--all", help="Show every check, not just each group's worst.")] = False,
    group: Annotated[Optional[str], typer.Option("--group", help="Only this group (e.g. latency).")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
    watch: Annotated[Optional[int], typer.Option("--watch", min=10, help="Re-evaluate every N seconds.")] = None,
    fire: Annotated[Optional[str], typer.Option("--fire", help="Demo only: make a group fire.")] = None,
    recover: Annotated[Optional[str], typer.Option("--recover", help="Demo only: make a group recover.")] = None,
) -> None:
    """Evaluate the nine detection signal groups once (or keep watching). Unknown is never shown as healthy."""
    import time

    from sre_kit.signals import GROUPS, STATE_RANK, summarize

    titles = dict(GROUPS)
    if group and group not in titles:
        _die(f"unknown group {group!r}; one of: {', '.join(titles)}")
    with _runtime(demo, state_dir_, config) as rt:
        if fire or recover:
            if not rt.demo:
                _die("--fire and --recover only work with --demo")
            try:
                if fire:
                    rt.signal_engine().demo_source.set_group(fire, "firing")  # type: ignore[union-attr]
                if recover:
                    rt.signal_engine().demo_source.set_group(recover, "healthy")  # type: ignore[union-attr]
            except ValueError as exc:
                _die(str(exc))
        while True:
            results = rt.signal_engine().evaluate(groups={group} if group else None)
            rt.store.save_readings(results)
            if as_json:
                print(json.dumps([r.model_dump(mode="json") for r in results], indent=2))
            else:
                table = Table(title=f"Detection signals at {utcnow():%H:%M:%S}Z")
                for col in ("group", "state", "service", "check", "value", "threshold", "age", "reason"):
                    table.add_column(col)
                for g in summarize(results):
                    rows = sorted(g.checks, key=lambda r: (-STATE_RANK[r.state], r.check)) if show_all else [g.worst]
                    for i, r in enumerate(rows):
                        if r is None:
                            continue
                        age = f"{r.data_age_seconds:.0f}s" if r.data_age_seconds is not None else "-"
                        table.add_row(titles[g.group] if i == 0 else "", _state(r.state), esc(r.service), r.check,
                                      esc(r.value_text()), esc(r.threshold_text()), age, esc(r.reason))
                console.print(table)
            if not watch:
                break
            time.sleep(watch)


@app.command()
def doctor(
    config: ConfigOpt = None,
    no_queries: Annotated[bool, typer.Option("--no-queries", help="Skip running each signal query.")] = False,
) -> None:
    """Check the config, test each connection read-only and run each query once. Exits 1 on a failure."""
    from sre_kit.doctor import run_doctor

    items = run_doctor(config, queries=not no_queries)
    style = {"ok": "[green]✔ ok[/]", "warn": "[yellow]▲ warn[/]", "fail": "[bold red]✖ fail[/]", "skip": "[dim]– skip[/]"}
    table = Table(title="sre-kit doctor")
    for col in ("area", "item", "result", "detail"):
        table.add_column(col)
    for it in items:
        table.add_row(it.area, esc(it.name), style[it.status], esc(it.detail))
    console.print(table)
    fails = sum(i.status == "fail" for i in items)
    console.print(f"{fails} problem(s) to fix, {sum(i.status == 'warn' for i in items)} warning(s)")
    raise typer.Exit(1 if fails else 0)


@changes_app.command("import")
def changes_import(file: Path, state_dir_: StateOpt = None) -> None:
    """Import change events from a JSON file into the store."""
    with ChangeStore(state_dir(state_dir_) / "changes.db") as store:
        console.print(f"imported {store.add(load_changes_file(file))} change events")


@changes_app.command("list")
def changes_list(state_dir_: StateOpt = None) -> None:
    """List stored change events."""
    with ChangeStore(state_dir(state_dir_) / "changes.db") as store:
        table = Table(title="Change events")
        for col in ("time", "id", "source", "service", "kind", "diff"):
            table.add_column(col)
        for e in store.all():
            table.add_row(f"{e.timestamp:%Y-%m-%d %H:%M}Z", esc(e.id), esc(e.source), esc(e.service), e.kind.value, esc(e.diff_summary))
        console.print(table)


@changes_app.command("sync")
def changes_sync(
    hours: Annotated[int, typer.Option(help="How far back to collect.")] = 24,
    argocd_url: Annotated[Optional[str], typer.Option(envvar="SRE_KIT_ARGOCD_URL")] = None,
    argocd_app: Annotated[Optional[list[str]], typer.Option("--argocd-app", help="app=service (repeatable).")] = None,
    grafana_url: Annotated[Optional[str], typer.Option(envvar="SRE_KIT_GRAFANA_URL")] = None,
    state_dir_: StateOpt = None,
) -> None:
    """Pull change markers from Argo CD and/or Grafana annotations into the store.

    Tokens come from ``SRE_KIT_ARGOCD_TOKEN`` and ``SRE_KIT_GRAFANA_TOKEN``.
    """
    from datetime import timedelta

    collectors: list[ChangeCollector] = []
    if argocd_url:
        apps = dict(a.split("=", 1) if "=" in a else (a, a) for a in argocd_app or [])
        if not apps:
            _die("--argocd-url needs at least one --argocd-app app=service")
        collectors.append(ArgoCDCollector(argocd_url, apps, token=os.environ.get("SRE_KIT_ARGOCD_TOKEN")))
    if grafana_url:
        collectors.append(GrafanaAnnotationsCollector(grafana_url, token=os.environ.get("SRE_KIT_GRAFANA_TOKEN")))
    if not collectors:
        _die("pass --argocd-url and/or --grafana-url")
    until = utcnow()
    with ChangeStore(state_dir(state_dir_) / "changes.db") as store:
        console.print(f"synced {sync(store, collectors, until - timedelta(hours=hours), until)} change events")


# ---------------------------------------------------------------------------
# sre-kit lab: the kind cluster sre-kit-lab, and nothing else
# ---------------------------------------------------------------------------

lab_app = typer.Typer(help="The kind lab (cluster sre-kit-lab only; any other context is refused).",
                      no_args_is_help=True)
app.add_typer(lab_app, name="lab")
LabContextOpt = Annotated[Optional[str], typer.Option(
    "--context", help="Only kind-sre-kit-lab is accepted (the kit uses its own kubeconfig for it), "
                      "except with --profile killercoda.")]


ProfileOpt = Annotated[str, typer.Option(
    "--profile", help="kind (default: the kit's own kind cluster) or killercoda (the small lab on an existing "
                      "disposable cluster of at most two nodes; needs --context and the typed phrase).")]
ConfirmOpt = Annotated[Optional[str], typer.Option(
    "--confirm", help="For --profile killercoda: the phrase 'disposable cluster' (asked for when left out).")]


def _lab(state: Path | None, context: str | None, profile: str = "kind", phrase: str | None = None):
    from sre_kit.lab import DISPOSABLE_PHRASE, PROFILES, DisposableLab, Lab

    say = lambda m: console.print(esc(m), highlight=False)  # noqa: E731
    if profile not in PROFILES:
        _die(f"unknown profile {profile!r}: choose from {', '.join(PROFILES)}")
    if profile == "kind":
        return Lab(state_dir(state), context=context, say=say)
    if not context:
        _die("--profile killercoda needs --context naming the cluster (the current context is never used)")
    if phrase is None:
        console.print(f"This changes the cluster behind context [bold]{esc(context)}[/]. Use it only on a "
                      "throwaway cluster (Killercoda, iximiuz, KodeKloud).")
        phrase = typer.prompt(f"Type '{DISPOSABLE_PHRASE}' to go on", default="", show_default=False)
    return DisposableLab(state_dir(state), context=context, say=say, profile=profile, phrase=phrase)


def _lab_call(fn) -> None:
    from sre_kit.lab import LabError, LabRefused

    try:
        fn()
    except LabRefused as e:
        _die(f"refused: {e}")
    except LabError as e:
        _die(str(e), 1)


@lab_app.command("up")
def lab_up(state: StateOpt = None, context: LabContextOpt = None, profile: ProfileOpt = "kind",
           confirm: ConfirmOpt = None) -> None:
    """Create the kind cluster sre-kit-lab, load the sample image and apply the lab overlay.

    With --profile killercoda: install the small lab (sample, Prometheus, kube-state-metrics,
    Alertmanager) on the existing disposable cluster named by --context instead.
    """
    from sre_kit.lab import (PROFILE_MEMORY_BYTES, PROFILE_SETUP_SECONDS, lab_config_path, profile_config_path,
                             webhook_token_from_env)

    lab = _lab(state, context, profile, confirm)
    out: list = []
    _lab_call(lambda: out.append(lab.up(webhook_token=webhook_token_from_env())))
    if profile != "kind":
        rep = out[0]
        used = (f"{rep.used_bytes / 1024**2:.0f} MiB measured ({rep.used_reason})" if rep.used_bytes is not None
                else f"memory not measured: {rep.used_reason}")
        console.print(f"small lab is up in {rep.seconds:.0f}s (limit {PROFILE_SETUP_SECONDS}s); limits "
                      f"{rep.limits_bytes / 1024**2:.0f} MiB, {esc(used)} (cap {PROFILE_MEMORY_BYTES // 1024**2} MiB)")
        console.print(f"Open it with: sre-kit ui --config {profile_config_path(profile)} --host 0.0.0.0 "
                      "--allow-host <the address Killercoda shows>   (needs $SRE_KIT_DASHBOARD_TOKEN)")
        if not (rep.within_time and rep.within_memory):
            console.print("[red]over budget[/]: " + "; ".join(
                m for ok, m in ((rep.within_time, "setup took longer than five minutes"),
                                (rep.within_memory, "measured memory is over 2 GiB")) if not ok))
            raise typer.Exit(1)
        return
    console.print(f"lab is up. Open it with: sre-kit ui --config {lab_config_path()}   "
                  "(or `sre-kit ui detection --config ...`). Prove it with: sre-kit lab prove")


@lab_app.command("break")
def lab_break(
    signal: Annotated[str, typer.Argument(help="errors, latency, traffic, saturation, canary, telemetry, "
                                               "logs_traces, probes")],
    state: StateOpt = None, context: LabContextOpt = None, profile: ProfileOpt = "kind", confirm: ConfirmOpt = None,
) -> None:
    """Break one signal of the sample service. `sre-kit lab restore` (or another break) undoes it."""
    lab = _lab(state, context, profile, confirm)
    out: list = []
    _lab_call(lambda: out.append(lab.break_(signal)))
    console.print(f"broke {esc(signal)}: {esc(out[0].how)}. Undo with: sre-kit lab restore")


@lab_app.command("restore")
def lab_restore(state: StateOpt = None, context: LabContextOpt = None, profile: ProfileOpt = "kind",
                confirm: ConfirmOpt = None) -> None:
    """Re-apply the lab overlay, undoing every break."""
    lab = _lab(state, context, profile, confirm)
    _lab_call(lab.restore)
    console.print("restored the lab overlay")


@lab_app.command("down")
def lab_down(state: StateOpt = None, context: LabContextOpt = None, profile: ProfileOpt = "kind",
             confirm: ConfirmOpt = None) -> None:
    """Delete the kind cluster sre-kit-lab (no other cluster is ever deleted).

    With --profile killercoda: delete only what the small lab installed (namespace sre-kit-lab
    and kube-state-metrics' read-only RBAC); the cluster itself is left alone.
    """
    lab = _lab(state, context, profile, confirm)
    _lab_call(lab.down)


@lab_app.command("prove")
def lab_prove(
    signal: Annotated[Optional[list[str]], typer.Option("--signal", help="Prove only these (repeatable).")] = None,
    fire_timeout: Annotated[int, typer.Option(help="Seconds to wait for a tile to fire.")] = 900,
    recover_timeout: Annotated[int, typer.Option(help="Seconds to wait for it to recover.")] = 900,
    state: StateOpt = None, context: LabContextOpt = None, profile: ProfileOpt = "kind", confirm: ConfirmOpt = None,
) -> None:
    """Break each signal in turn, check its Detection tile fires, restore, and record the proof."""
    from sre_kit.lab import engine_tiles, lab_environment, lab_runtime, prove

    lab = _lab(state, context, profile, confirm)
    results: list = []

    def go() -> None:
        rt = lab_runtime(state, profile)
        try:
            def record(group: str, detail: dict) -> None:
                rt.store.add_proof("detection", group, environment=lab_environment(lab), detail=detail)
            results.extend(prove(lab, engine_tiles(rt), record, signals=signal,
                                 fire_timeout=fire_timeout, recover_timeout=recover_timeout))
            _record_lab_runs(rt.store, "live-detection", results, "Detection fires on a real break",
                             lambda r: r.detail.get("fired_after_s"))
        finally:
            rt.close()

    _lab_call(go)
    table = Table("signal", "result", "detail")
    for r in results:
        if r.ok:
            table.add_row(r.signal, "[green]proven[/]",
                          esc(f"fired after {r.detail['fired_after_s']}s ({r.detail['fired_with']}), "
                              f"recovered after {r.detail['recovered_after_s']}s"))
        else:
            table.add_row(r.signal, "[dim]skipped[/]" if r.detail.get("skipped") else "[red]not proven[/]",
                          esc(r.reason))
    console.print(table)
    if any(not r.ok and not r.detail.get("skipped") for r in results):
        raise typer.Exit(1)


def _record_lab_runs(store, category: str, results: list, title: str, seconds) -> None:  # noqa: ANN001
    """Record lab results on the Verification scorecard (mode lab; skipped signals are not runs)."""
    import uuid

    batch = f"lab-{category}-{utcnow():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:6]}"
    for r in results:
        if r.detail.get("skipped"):
            continue
        secs = seconds(r)
        store.save_gameday_run(batch, f"{category}-{r.signal}", category=category, mode="lab", passed=r.ok,
                               duration_ms=float(secs or 0) * 1000,
                               data={"title": f"{title}: {r.signal}", "signal": r.signal,
                                     "detail": (f"took {secs}s" if r.ok else r.reason), **r.detail})


@lab_app.command("recover")
def lab_recover(
    signal: Annotated[str, typer.Argument(help="errors, latency, saturation, canary, telemetry or logs_traces")],
    fire_timeout: Annotated[int, typer.Option(help="Seconds to wait for the tile to fire.")] = 900,
    recover_timeout: Annotated[int, typer.Option(help="Seconds to wait for it to recover after the rollback.")] = 900,
    state: StateOpt = None, context: LabContextOpt = None, profile: ProfileOpt = "kind", confirm: ConfirmOpt = None,
) -> None:
    """Break a signal with a bad rollout, run Stage 3's rollback after you confirm it, and prove recovery."""
    from sre_kit.lab import CONTEXT, engine_tiles, lab_environment, lab_runtime, recover

    lab = _lab(state, context, profile, confirm)
    ENVIRONMENT = lab_environment(lab)  # noqa: N806
    results: list = []

    def confirm(commands: list[str]) -> bool:
        console.print(f"Stage 3 proposes these commands for [bold]{esc(lab.context or CONTEXT)}[/] "
                      "(namespace sre-kit-lab only):")
        for c in commands:
            console.print(f"  {esc(c)}", highlight=False)
        typed = typer.prompt("Type 'roll back' to run them now, anything else to stop", default="", show_default=False)
        return typed.strip().lower() == "roll back"

    def go() -> None:
        rt = lab_runtime(state, profile)
        try:
            def record(sig: str, detail: dict) -> None:
                rt.store.add_proof("mitigation", "recovery", environment=ENVIRONMENT, detail={"signal": sig, **detail})
                rt.store.add_proof("verification", "recovery", environment=ENVIRONMENT,
                                   detail={"signal": sig, **detail})
            res = recover(lab, engine_tiles(rt), record, signal, config=rt.config, confirm=confirm,
                          fire_timeout=fire_timeout, recover_timeout=recover_timeout)
            results.append(res)
            _record_lab_runs(rt.store, "recovery", [res], "Mitigation recovers the service",
                             lambda r: r.detail.get("recovered_after_s"))
        finally:
            rt.close()

    _lab_call(go)
    r = results[0]
    if r.ok:
        console.print(f"[green]recovered[/]: fired after {r.detail['fired_after_s']}s, recovered "
                      f"{r.detail['recovered_after_s']}s after the rollback")
        return
    console.print(f"[red]not proven[/]: {esc(r.reason)} (the lab overlay was re-applied)")
    raise typer.Exit(1)


# --- Verification -------------------------------------------------------------------------------------


verify_app = typer.Typer(help="Stage 6: verification replays and the alert-path check.", no_args_is_help=False)
app.add_typer(verify_app, name="verify")


@verify_app.callback(invoke_without_command=True)
def verify(
    ctx: typer.Context,
    suite: Annotated[Optional[list[str]], typer.Option(
        "--suite", help="replay, must-not-blame, tool-failures, past or all (repeatable; default all).")] = None,
    state_dir_: StateOpt = None,
    record: Annotated[bool, typer.Option("--record/--no-record", help="Save results for the scorecard.")] = True,
) -> None:
    """Stage 6: run the verification replays and print the results (nothing live is touched)."""
    if ctx.invoked_subcommand:
        return
    from sre_kit import verification as vf
    from sre_kit.store import IncidentStore

    with IncidentStore(state_dir(state_dir_) / "incidents.db") as store:
        try:
            batch = vf.run_suites(store, suite or ["all"], actor="cli", record=record, label="cli")
        except vf.VerificationError as exc:
            _die(str(exc))
        score = vf.scorecard(store) if record else None
    regress = {r["scenario"]: r["regression"] for r in (score["runs"] if score else []) if r["batch"] == batch["batch"]}
    table = Table(title=f"Verification: {vf.MODE_TEXT['replay']}")
    for col in ("suite", "case", "result", "time", "detail"):
        table.add_column(col)
    for r in batch["results"]:
        res = "[bold green]PASS[/]" if r["passed"] else "[bold red]FAIL[/]"
        if regress.get(r["key"]):
            res += f" [yellow]regression: {esc(regress[r['key']])}[/]"
        table.add_row(vf.SUITES[r["category"]], esc(r["title"]), res, vf._secs(r["duration_ms"]), esc(r["detail"]))
    console.print(table)
    console.print(f"{batch['passed']}/{batch['total']} passed. {vf.CAVEAT}")
    if batch["total"] == 0:
        console.print("nothing to run (no past incidents saved yet?)")
    raise typer.Exit(0 if batch["passed"] == batch["total"] else 1)


@verify_app.command("alert-path")
def verify_alert_path(
    state_dir_: StateOpt = None,
    config_path: ConfigOpt = None,
    demo: Annotated[bool, typer.Option("--demo", help="Simulate it in the demo database; nothing is sent.")] = False,
) -> None:
    """Send one labeled test alert through Alertmanager and check that it becomes an incident."""
    from sre_kit import verification as vf
    from sre_kit.runtime import Runtime

    rt = Runtime.open(state=state_dir_, config_path=config_path, demo=demo, no_llm=True)
    try:
        am = rt.config.verification.alertmanager.url
        where = "the demo database (simulated, nothing is sent)" if demo else f"Alertmanager at {am or '(not set)'}"
        service = vf.test_service(rt.config)
        console.print(f"This sends one alert labeled {vf.TEST_LABEL}=<id> for service {esc(service or '-')} to "
                      f"{esc(where)}. Alertmanager routes it like any alert: if a route sends it to a pager, "
                      "it will page. The incident it opens stays open until a person resolves it.")
        typed = typer.prompt(f"Type '{vf.CONFIRM_PHRASE}' to send it", default="", show_default=False)
        try:
            r = vf.run_alert_path(rt, actor="cli", confirm=typed,
                                  sleep=time_sleep_with_dots)
        except vf.VerificationError as exc:
            _die(str(exc))
    finally:
        rt.close()
    label = vf.MODE_TEXT[r.mode] + (" (simulated)" if demo else "")
    console.print(f"{'[green]PASS[/]' if r.passed else '[red]FAIL[/]'} ({label}): {esc(r.detail)}")
    raise typer.Exit(0 if r.passed else 1)


# --- Response (on-call, paging, chat, status page) ------------------------------------------------

response_app = typer.Typer(help="Response: on-call, paging, Slack and Teams, and the status page.", no_args_is_help=True)
app.add_typer(response_app, name="response")


@response_app.command("run")
def response_run(
    state_dir_: StateOpt = None,
    config_path: ConfigOpt = None,
    demo: DemoOpt = False,
    once: Annotated[bool, typer.Option("--once", help="Run one pass and exit.")] = False,
) -> None:
    """Run the paging loop (and Slack Socket Mode) without the dashboards: for an always-on server."""
    import signal
    import threading

    from sre_kit.response.engine import TICK_SECONDS, ResponseService
    from sre_kit.response.slack import SocketMode

    rt = _runtime(demo, state_dir_, config_path, no_llm=True)
    svc = ResponseService(rt)
    stop = threading.Event()
    sock = None
    try:
        if once:
            r = svc.tick()
            console.print(esc(json.dumps(r, default=str)))
            return
        if not demo:
            sock = SocketMode(svc)
            ok, why = sock.ready()
            console.print(f"Slack commands: {esc(why)}")
            if ok:
                sock.start()
        ok, why = svc.providers.heartbeat.ready()
        console.print(("Heartbeat: " if ok else "[red]WARNING:[/] ") + esc(why))
        console.print(f"Paging loop running every {TICK_SECONDS} s as {esc(svc.instance)}. Ctrl-C to stop.")
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        while not stop.is_set():
            try:
                r = svc.tick()
                if r.get("started") or r.get("fired"):
                    console.print(esc(json.dumps(r, default=str)))
            except Exception as exc:  # noqa: BLE001 - keep paging; say what failed
                console.print(f"[red]tick failed:[/] {type(exc).__name__}")
            stop.wait(TICK_SECONDS)
    except KeyboardInterrupt:
        pass
    finally:
        if sock:
            sock.stop()
        svc.release()
        rt.close()


@response_app.command("test-page")
def response_test_page(
    channel: Annotated[str, typer.Option("--channel", help="ntfy, email, sms, voice, pagerduty, slack, teams or heartbeat")],
    to: Annotated[Optional[str], typer.Option("--to", help="The person (a key under response.people) for ntfy, email, sms and voice.")] = None,
    yes: Annotated[bool, typer.Option("--yes", help="Don't ask for confirmation.")] = False,
    state_dir_: StateOpt = None,
    config_path: ConfigOpt = None,
    demo: DemoOpt = False,
) -> None:
    """Send one clearly labeled test message on one channel. Only when you run it."""
    from sre_kit.response.engine import ResponseError, ResponseService

    rt = _runtime(demo, state_dir_, config_path, no_llm=True)
    try:
        svc = ResponseService(rt)
        where = f"{channel}" + (f" to {to}" if to else "")
        if not demo and not yes:
            typer.confirm(f"Send one test message labeled [TEST] by {where}? This is a real message", abort=True)
        try:
            res = svc.test_page(channel, person=to, actor="cli")
        except ResponseError as exc:
            _die(str(exc))
            return
    finally:
        rt.close()
    ok = res.status in ("sent", "delivered")
    console.print(f"{'[green]' if ok else '[red]'}{res.status.capitalize()}[/]: {esc(res.detail)}")
    raise typer.Exit(0 if ok else 1)


@response_app.command("ack")
def response_ack(
    incident_id: Annotated[str, typer.Argument(help="Incident id")],
    by: Annotated[str, typer.Option("--by", help="Your name")],
    state_dir_: StateOpt = None,
    config_path: ConfigOpt = None,
    demo: DemoOpt = False,
) -> None:
    """Acknowledge an incident: paging stops."""
    from sre_kit.response.engine import ResponseError, ResponseService

    rt = _runtime(demo, state_dir_, config_path, no_llm=True)
    try:
        try:
            ResponseService(rt).acknowledge(incident_id, actor=by)
        except (ResponseError, KeyError) as exc:
            _die(str(exc) if isinstance(exc, ResponseError) else f"no incident {incident_id}")
    finally:
        rt.close()
    console.print(f"Acknowledged {esc(incident_id)} as {esc(by)}: paging stopped.")


@response_app.command("oncall")
def response_oncall(
    state_dir_: StateOpt = None,
    config_path: ConfigOpt = None,
    demo: DemoOpt = False,
    days: Annotated[int, typer.Option(min=1, max=35, help="Look this many days ahead for gaps.")] = 7,
) -> None:
    """Who is on call now and next, and any gaps in cover."""
    from sre_kit.response import oncall
    from sre_kit.response.store import ResponseStore
    from sre_kit.store import utcnow

    rt = _runtime(demo, state_dir_, config_path, no_llm=True)
    try:
        rc = rt.config.response
        now = utcnow()
        ovs = ResponseStore(rt.store).overrides(now=now)
        if not rc.rotations:
            _die("no rotations: add response.people and response.rotations to the config", 1)
        for key, rot in rc.rotations.items():
            cur, nxt = oncall.who(rc, key, now, ovs)
            name = rc.people[cur.person].name if cur.person else f"nobody ({cur.source})"
            line = f"{esc(key)}: {esc(name)}"
            if cur.until:
                line += f" until {esc(oncall.local_text(cur.until, rot.timezone))}"
            if nxt:
                nn = rc.people[nxt.person].name if nxt.person else f"nobody ({nxt.source})"
                line += f"; next {esc(nn)}"
            console.print(line)
        gaps = oncall.gaps(rc, now, ovs, days=days)
        for g in gaps:
            console.print(f"[yellow]gap[/] {esc(g['name'])}: {esc(g['reason'])} "
                          f"{g['start']:%a %d %b %H:%M} to {g['end']:%a %d %b %H:%M} UTC")
        if not gaps:
            console.print(f"No gaps in cover in the next {days} days.")
    finally:
        rt.close()


@response_app.command("status-page")
def response_status_page(
    out: Annotated[Optional[Path], typer.Option("--out", help="Directory to write (default: response.status_page.output_dir).")] = None,
    state_dir_: StateOpt = None,
    config_path: ConfigOpt = None,
    demo: DemoOpt = False,
) -> None:
    """Write the static status site (public/ and internal/, each with an RSS feed) to host separately."""
    from sre_kit.response import statuspage
    from sre_kit.response.store import ResponseStore
    from sre_kit.store import iso, utcnow

    rt = _runtime(demo, state_dir_, config_path, no_llm=True)
    try:
        target = out or (Path(rt.config.response.status_page.output_dir)
                         if rt.config.response.status_page.output_dir else None)
        if target is None:
            _die("pass --out DIR or set response.status_page.output_dir")
            return
        written = statuspage.build(rt.config, rt.store, ResponseStore(rt.store), Path(target), utcnow())
        count = sum(len(v) for v in written.values())
        rt.store.set_meta("resp_status_built_at", iso(utcnow()))
        rt.store.audit("response.status_page", "built", actor="cli", files=count)
    finally:
        rt.close()
    console.print(f"Wrote {count} files to {esc(str(target))}. Publish the public/ folder; keep internal/ private.")


@app.command("export")
def export_cmd(
    out: Annotated[Path, typer.Option("--out", help="The file to write (JSON).")],
    incident: Annotated[Optional[list[str]], typer.Option("--incident", help="Only these incidents (repeatable).")] = None,
    demo: DemoOpt = False, state_dir_: StateOpt = None,
) -> None:
    """Save incidents, postmortems and GameDay and practice results as one file (import it elsewhere)."""
    from sre_kit import transfer

    rt = _runtime(demo, state_dir_, None, no_llm=True)
    try:
        doc = transfer.export(rt.store, incident_ids=incident or None, demo=demo)
    except transfer.TransferError as e:
        _die(str(e))
        return
    finally:
        rt.close()
    out.write_text(transfer.dumps(doc))
    n = sum(len(v) for v in doc["results"].values())
    console.print(f"Wrote {esc(str(out))}: {len(doc['incidents'])} incidents, "
                  f"{sum(1 for d in doc['postmortems'].values() if d['postmortems'])} postmortems, {n} results")


@app.command("import")
def import_cmd(
    file: Annotated[Path, typer.Argument(help="A file from `sre-kit export`.")],
    demo: DemoOpt = False, state_dir_: StateOpt = None,
) -> None:
    """Read an export file into this machine's database. Nothing already here is overwritten."""
    from sre_kit import transfer

    try:
        if file.stat().st_size > transfer.MAX_BYTES:
            _die(f"{file} is over {transfer.MAX_BYTES // 1024**2} MiB")
        text = file.read_bytes()
    except OSError as e:
        _die(f"cannot read {file}: {e}")
        return
    rt = _runtime(demo, state_dir_, None, no_llm=True)
    try:
        rep = transfer.import_(rt.store, text, demo_store=demo)
    except transfer.TransferError as e:
        _die(str(e), 1)
        return
    finally:
        rt.close()
    console.print(esc(rep.text()))


from sre_kit.practice.cli import host_check as _host_check, practice_app  # noqa: E402

app.add_typer(practice_app, name="practice")
app.command("host-check")(_host_check)


def time_sleep_with_dots(s: float) -> None:
    import time

    console.print(".", end="")
    time.sleep(s)


if __name__ == "__main__":
    app()
