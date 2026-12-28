"""``sre-kit``: Typer CLI covering Stages 1-6.

Every stage accepts ``--demo`` to run on bundled fixtures with no external services.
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
from sre_kit.adapters.prometheus import MetricsSource, PrometheusMetricsSource
from sre_kit.demo import demo_alert, demo_metrics, demo_store
from sre_kit.llm import LLMClient
from sre_kit.models import EvidenceBundle, utcnow
from sre_kit.paths import fixtures_dir, incidents_dir, state_dir
from sre_kit.stages.s1_detect import actionable, handle_webhook, parse_webhook
from sre_kit.stages.s2_triage import TriageConfig, triage as run_triage
from sre_kit.stages.s3_mitigate import plan_rollback, run_mitigation
from sre_kit.stages.s4_learn import write_postmortem
from sre_kit.stages.s5_prevent import Level, exit_code, scan
from sre_kit.stages.s6_verify import run_gameday

app = typer.Typer(help="AI-assisted SRE incident handling: detect, triage, mitigate, learn, prevent, verify.",
                  no_args_is_help=True, add_completion=False)
changes_app = typer.Typer(help="Manage the SQLite change-event store.", no_args_is_help=True)
app.add_typer(changes_app, name="changes")
console = Console()

DemoOpt = Annotated[bool, typer.Option("--demo", help="Use bundled fixtures (no external services).")]
StateOpt = Annotated[Optional[Path], typer.Option("--state-dir", help="State directory [default: $SRE_KIT_HOME or ./.sre-kit]")]
NoLLMOpt = Annotated[bool, typer.Option("--no-llm", help="Skip the LLM; use the deterministic analysis.")]
PromOpt = Annotated[Optional[str], typer.Option("--prometheus-url", envvar="SRE_KIT_PROMETHEUS_URL",
                                                help="Prometheus / Thanos Query base URL (live mode).")]
ContextOpt = Annotated[int, typer.Option("--context-minutes", min=15, max=30, help="Incident window length.")]
IncidentOpt = Annotated[Optional[Path], typer.Option("--incident", help="Saved incident JSON (default with --demo: the demo incident).")]


def _die(msg: str, code: int = 2) -> None:
    console.print(f"[red]error:[/] {msg}")
    raise typer.Exit(code)


def _sources(demo: bool, state: Path, prometheus_url: str | None) -> tuple[MetricsSource, ChangeStore]:
    if demo:
        return demo_metrics(), demo_store(state)
    if not prometheus_url:
        _die("live mode needs --prometheus-url (or SRE_KIT_PROMETHEUS_URL); or pass --demo")
    return PrometheusMetricsSource(prometheus_url, token=os.environ.get("SRE_KIT_PROMETHEUS_TOKEN")), ChangeStore(state / "changes.db")


def _llm(no_llm: bool) -> LLMClient | None:
    return None if no_llm else LLMClient()


def _payload(path: Path | None, demo: bool) -> dict:
    if path:
        return json.loads(path.read_text())
    if demo:
        return demo_alert()
    _die("pass an Alertmanager webhook JSON file, or --demo")
    raise AssertionError  # unreachable


def _incident_path(incident: Path | None, demo: bool, state: Path, no_llm: bool = True) -> Path:
    """Resolve the incident file; in demo mode create it by running triage if missing."""
    if incident:
        if not incident.is_file():
            _die(f"incident file not found: {incident}")
        return incident
    if not demo:
        _die("pass --incident PATH, or --demo")
    [inc] = actionable(parse_webhook(demo_alert()))
    path = incidents_dir(state) / f"{inc.id}.json"
    if not path.exists():
        console.print("[dim]demo incident not found; running triage first[/]")
        with demo_store(state) as store:
            run_triage(inc, demo_metrics(), store, llm=_llm(no_llm)).save(incidents_dir(state))
    return path


def _print_bundle(bundle: EvidenceBundle) -> None:
    inc = bundle.incident
    console.print(Panel.fit(
        f"[bold]{inc.id}[/]  service=[cyan]{inc.service}[/]  severity=[bold red]{inc.severity.value}[/]  "
        f"burn={inc.burn_rate or '?'}x  alert={inc.started_at:%Y-%m-%d %H:%M}Z\n"
        f"baseline {bundle.windows.baseline_start:%H:%M}-{bundle.windows.baseline_end:%H:%M}Z, "
        f"incident {bundle.windows.incident_start:%H:%M}-{bundle.windows.incident_end:%H:%M}Z",
        title="Incident"))
    sig = Table(title="Deterministic checks", show_lines=False)
    for col in ("check", "fired", "baseline", "observed", "detail"):
        sig.add_column(col)
    for s in bundle.signals:
        sig.add_row(s.name, "[bold red]YES[/]" if s.fired else "no",
                    "-" if s.baseline is None else str(s.baseline), "-" if s.observed is None else str(s.observed), esc(s.detail))
    console.print(sig)
    cand = Table(title="Ranked candidate changes")
    for col in ("#", "change", "kind", "service", "min before", "score", "why"):
        cand.add_column(col)
    for c in bundle.candidates:
        cand.add_row(str(c.rank), esc(c.change.id), c.change.kind.value, esc(c.change.service),
                     f"{c.minutes_before_alert:.0f}", f"{c.score:.2f}", esc("; ".join(c.reasons[1:])))
    console.print(cand)
    a = bundle.analysis
    if a:
        body = (f"culprit: [bold]{esc(str(a.culprit_change_id))}[/]\nfailure class: [bold]{a.failure_class.value}[/]   "
                f"confidence: [bold]{a.confidence}[/]\n{esc(a.confidence_rationale)}\n\n"
                f"verify: [green]{esc(a.next_verification_command)}[/]")
        body += "".join(f"\n[yellow]note:[/] {esc(n)}" for n in a.notes)
        console.print(Panel(body, title=f"Analysis ({a.source}{' / ' + a.model if a.model else ''})"))


@app.command()
def detect(
    payload: Annotated[Optional[Path], typer.Argument(help="Alertmanager webhook JSON file.")] = None,
    demo: DemoOpt = False,
    state_dir_: StateOpt = None,
    no_llm: NoLLMOpt = False,
    prometheus_url: PromOpt = None,
    context_minutes: ContextOpt = 20,
) -> None:
    """Stage 1: parse a burn-rate webhook and auto-run triage for page/ticket alerts."""
    state = state_dir(state_dir_)
    data = _payload(payload, demo)
    incidents = parse_webhook(data)
    table = Table(title="Alertmanager webhook")
    for col in ("incident", "service", "severity", "burn rate", "started"):
        table.add_column(col)
    for i in incidents:
        table.add_row(i.id, i.service, i.severity.value, f"{i.burn_rate or '?'}x", f"{i.started_at:%Y-%m-%d %H:%M}Z")
    console.print(table)
    if not actionable(incidents):
        console.print("no page/ticket incidents; nothing to triage")
        return
    metrics, store = _sources(demo, state, prometheus_url)
    with store:
        bundles = handle_webhook(data, metrics, store, incidents_dir(state), llm=_llm(no_llm),
                                 cfg=TriageConfig(context_minutes=context_minutes))
    for b in bundles:
        top = b.top.change.id if b.top else "none"
        console.print(f"[green]triaged[/] {b.incident.id}: top candidate [bold]{top}[/] -> "
                      f"{incidents_dir(state) / (b.incident.id + '.json')}")


@app.command()
def triage(
    alert: Annotated[Optional[Path], typer.Option("--alert", help="Alertmanager webhook JSON file.")] = None,
    demo: DemoOpt = False,
    state_dir_: StateOpt = None,
    no_llm: NoLLMOpt = False,
    prometheus_url: PromOpt = None,
    context_minutes: ContextOpt = 20,
    as_json: Annotated[bool, typer.Option("--json", help="Print the evidence bundle as JSON.")] = False,
) -> None:
    """Stage 2: correlate signals with change markers and rank likely culprits."""
    state = state_dir(state_dir_)
    incidents = actionable(parse_webhook(_payload(alert, demo)))
    if not incidents:
        _die("no page/ticket incident in the payload", 1)
    metrics, store = _sources(demo, state, prometheus_url)
    with store:
        bundle = run_triage(incidents[0], metrics, store, llm=_llm(no_llm), cfg=TriageConfig(context_minutes=context_minutes))
    path = bundle.save(incidents_dir(state))
    if as_json:
        print(bundle.model_dump_json(indent=2))
        return
    _print_bundle(bundle)
    console.print(f"evidence saved to [bold]{path}[/]")


@app.command()
def mitigate(
    incident: IncidentOpt = None,
    demo: DemoOpt = False,
    state_dir_: StateOpt = None,
    change: Annotated[Optional[str], typer.Option("--change", help="Roll back this change id instead of the culprit.")] = None,
    execute: Annotated[bool, typer.Option("--execute", help="Actually run the command (asks [y/N] first).")] = False,
) -> None:
    """Stage 3: map the culprit to a rollback command. Dry-run unless --execute and confirmed."""
    state = state_dir(state_dir_)
    path = _incident_path(incident, demo, state)
    bundle = EvidenceBundle.load(path)
    plan = plan_rollback(bundle, change)
    if plan.change:
        console.print(f"target: [bold]{esc(plan.change.id)}[/] ({plan.change.kind.value} on {esc(plan.change.service)}): {esc(plan.change.diff_summary)}")

    def confirm(command: str) -> bool:
        if not sys.stdin.isatty():
            console.print("[yellow]stdin is not a terminal; refusing to execute without interactive confirmation[/]")
            return False
        console.print(f"about to run: [bold red]{esc(command)}[/]")
        try:
            return typer.confirm("Execute this rollback?", default=False)
        except (typer.Abort, EOFError, KeyboardInterrupt):  # Ctrl-C / EOF at the prompt == "no"
            return False

    action = run_mitigation(bundle, plan, execute=execute, confirm=confirm, save_to=path.parent)
    if action.mode == "unavailable":
        console.print(f"[yellow]no automated rollback:[/] {esc(plan.reason)}")
    elif action.mode == "dry-run":
        console.print(Panel(f"[bold]{esc(str(plan.command))}[/]\n{esc(plan.reason)}", title="DRY RUN: would run"))
        console.print("re-run with [bold]--execute[/] to run it (you will be asked to confirm)")
    elif action.mode == "declined":
        console.print("[yellow]declined; nothing was run[/]")
    else:
        color = "green" if action.mode == "executed" else "red"
        console.print(f"[{color}]{action.mode}[/] (exit {action.exit_code})\n{esc(action.output or '')}")
    console.print(f"logged [bold]{action.mode}[/] to {path}")
    if action.mode == "failed":
        raise typer.Exit(1)


@app.command()
def postmortem(
    incident: IncidentOpt = None,
    demo: DemoOpt = False,
    state_dir_: StateOpt = None,
    out: Annotated[Path, typer.Option("--out", help="Output directory.")] = Path("postmortems"),
    llm_summary: Annotated[bool, typer.Option("--llm-summary", help="Add a labeled LLM-drafted narrative paragraph.")] = False,
    adr_dir: Annotated[str, typer.Option("--adr-dir", help="Where ADRs live (for the link).")] = "docs/adr",
    adr_number: Annotated[int, typer.Option("--adr-number", min=1)] = 1,
) -> None:
    """Stage 4: draft a blameless postmortem from the saved evidence and mitigation log."""
    state = state_dir(state_dir_)
    bundle = EvidenceBundle.load(_incident_path(incident, demo, state))
    path = write_postmortem(bundle, out, llm=LLMClient() if llm_summary else None, adr_dir=adr_dir, adr_number=adr_number)
    console.print(f"[green]postmortem written:[/] {path}")


@app.command()
def check(
    path: Annotated[Optional[Path], typer.Argument(help="File or directory to scan.")] = None,
    demo: DemoOpt = False,
    fmt: Annotated[str, typer.Option("--format", help="table | github | json")] = "table",
    fail_on: Annotated[str, typer.Option("--fail-on", help="critical | warning")] = "critical",
) -> None:
    """Stage 5: pre-merge guardrails for K8s YAML, Terraform and alert rules. Exits 1 on findings."""
    target = path or (fixtures_dir() / "sample_manifests" if demo else None)
    if target is None or not target.exists():
        _die("pass a path to scan, or --demo")
    if fail_on not in {"critical", "warning"} or fmt not in {"table", "github", "json"}:
        _die("--format must be table|github|json and --fail-on critical|warning")
    findings = scan(target)
    if fmt == "github":
        for f in findings:
            print(f.github())
    elif fmt == "json":
        print(json.dumps([{**f.__dict__, "level": f.level.name.lower()} for f in findings], indent=2))
    else:
        table = Table(title=f"Guardrail findings: {target}")
        for col in ("level", "file:line", "rule", "resource", "message"):
            table.add_column(col)
        for f in findings:
            color = "red" if f.level is Level.CRITICAL else "yellow"
            table.add_row(f"[{color}]{f.level.name.lower()}[/]", esc(f"{f.file}:{f.line}"), f.rule, esc(f.resource), esc(f.message))
        console.print(table if findings else "[green]no findings[/]")
        crit = sum(f.level is Level.CRITICAL for f in findings)
        console.print(f"{crit} critical, {len(findings) - crit} warning")
    raise typer.Exit(exit_code(findings, Level[fail_on.upper()]))


@app.command()
def gameday(
    scenario: Annotated[Optional[list[str]], typer.Option("--scenario", help="Run only these scenario keys.")] = None,
    use_llm: Annotated[bool, typer.Option("--llm", help="Also run the LLM analysis (ranking stays deterministic).")] = False,
) -> None:
    """Stage 6: replay synthetic failures through Stages 1-3 and print a scorecard."""
    try:
        results = run_gameday(scenario, llm=LLMClient() if use_llm else None)
    except ValueError as exc:
        _die(str(exc))
    table = Table(title="GameDay scorecard")
    for col in ("scenario", "expected culprit", "ranked #1", "class", "S1 detect", "S2 triage", "S3 rollback", "result"):
        table.add_column(col)
    ok = lambda b: "[green]pass[/]" if b else "[red]FAIL[/]"  # noqa: E731
    for r in results:
        table.add_row(r.scenario.title, r.scenario.expected_culprit, r.ranked_first or "-",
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
) -> None:
    """Run the Alertmanager webhook receiver (POST /webhook/alertmanager)."""
    import uvicorn

    if demo:
        os.environ["SRE_KIT_DEMO"] = "1"
    if no_llm:
        os.environ["SRE_KIT_NO_LLM"] = "1"
    uvicorn.run("sre_kit.api:app", host=host, port=port)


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


if __name__ == "__main__":
    app()
