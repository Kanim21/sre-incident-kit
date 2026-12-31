"""``sre-kit practice`` and ``sre-kit host-check``: test the kit on many platforms.

``check`` runs first and only reads. ``up``, ``run`` and ``down`` refuse unless ``check`` says
the target fits, and they work only on clusters the kit created (kind ``sre-kit-lab`` and
``sre-kit-aiopslab``) or that the person confirms are disposable with the typed phrase.
"""

from __future__ import annotations

import contextlib
import json
import re
import signal
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Any, Optional

import typer
from rich.console import Console
from rich.markup import escape as esc
from rich.table import Table

from sre_kit.paths import state_dir
from sre_kit.practice.targets import BUILD_ORDER, TARGETS

console = Console()
practice_app = typer.Typer(
    help="Test the kit on other platforms: list, check (read-only), up, run and down.", no_args_is_help=True)

StateOpt = Annotated[Optional[Path], typer.Option("--state-dir", help="State directory [default: $SRE_KIT_HOME or ./.sre-kit]")]
TargetArg = Annotated[str, typer.Argument(help="A target from `sre-kit practice list`.")]
ContextOpt = Annotated[Optional[str], typer.Option(
    "--context", help="killercoda, iximiuz, kodekloud: the disposable cluster's context (the current context is never used).")]
ConfirmOpt = Annotated[Optional[str], typer.Option(
    "--confirm", help="For a disposable cluster: the phrase 'disposable cluster' (asked for when left out).")]
HostOpt = Annotated[Optional[str], typer.Option("--host", help="linux-vm: the SSH host (your existing SSH setup).")]
AiopsOpt = Annotated[Optional[Path], typer.Option(
    "--aiopslab-dir", help="aiopslab: your AIOpsLab checkout (pinned commit, see DECISIONS.md).")]
SmallOpt = Annotated[bool, typer.Option("--small", help="otel-demo: the smaller profile with fewer services.")]

_SCENARIO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$")


def _die(msg: str, code: int = 2) -> None:
    console.print(f"[red]error:[/] {esc(msg)}")
    raise typer.Exit(code)


def _say(m: str) -> None:
    console.print(esc(m), highlight=False)


def _target(name: str) -> Any:
    t = TARGETS.get(name)
    if t is None:
        _die(f"unknown target {name!r}; one of {', '.join(TARGETS)}")
    return t


@contextlib.contextmanager
def _sigterm_as_interrupt() -> Iterator[None]:
    """Turn SIGTERM into KeyboardInterrupt so every fault is undone and every experiment deleted."""
    def handler(signum: int, frame: Any) -> None:  # noqa: ARG001
        raise KeyboardInterrupt
    old = signal.signal(signal.SIGTERM, handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, old)


def _calls(fn: Any) -> Any:
    from sre_kit.lab import LabError, LabRefused
    from sre_kit.practice.engine import PracticeError
    from sre_kit.practice.hostcheck import HostCheckError

    try:
        with _sigterm_as_interrupt():
            return fn()
    except LabRefused as e:
        _die(f"refused: {e}")
    except (LabError, PracticeError, HostCheckError) as e:
        _die(str(e), 1)
    except KeyboardInterrupt:
        _die("interrupted; the fault was undone", 130)


# ---------------------------------------------------------------- list / check

@practice_app.command("list")
def practice_list() -> None:
    """The targets, where they run, and which tools are planned there."""
    table = Table("target", "where", "tools planned", "version", "status")
    for name in BUILD_ORDER:
        t = TARGETS[name]
        table.add_row(name, esc(t.where), esc(t.tool_text()), esc(t.version),
                      "[red]✗ impractical[/] (`check` says why)" if t.impractical else "run `check` first")
    console.print(table)


def _report(name: str, state: Path | None, *, context: str | None = None, host: str | None = None,
            aiopslab_dir: Path | None = None, small: bool = False) -> Any:
    from sre_kit.practice.check import Probe, check

    return check(name, Probe(state_dir(state)), profile="small" if small else None, context=context, host=host,
                 aiopslab_dir=aiopslab_dir)


def _print_report(rep: Any) -> None:
    table = Table("what", "needed", "available", "result")
    for r in rep.rows:
        mark = {True: "[green]✓ enough[/]", False: "[red]✗ not enough[/]", None: "[yellow]? Unknown[/]"}[r.ok]
        if not r.required and r.ok is not True:
            mark += " [dim](optional)[/]"
        table.add_row(esc(r.what), esc(r.need), esc(r.have), mark + (f" [dim]{esc(r.reason)}[/]" if r.reason else ""))
    console.print(f"[bold]{esc(rep.target)}[/] ({esc(rep.where)}; {esc(rep.version)})")
    if rep.rows:
        console.print(table)
    for n in rep.notes:
        console.print(f"[dim]note:[/] {esc(n)}")
    t = TARGETS[rep.target]
    if rep.fits:
        console.print(f"[green]✓ fits[/]. Tools that will work there: {esc(t.tool_text(rep.tools))}")
    else:
        console.print("[red]✗ does not fit[/]; nothing will be started. Tools that will work there: none")
        for b in rep.blockers:
            console.print(f"  - {esc(b)}")


@practice_app.command("check")
def practice_check(target: TargetArg, state: StateOpt = None, context: ContextOpt = None, host: HostOpt = None,
                   aiopslab_dir: AiopsOpt = None, small: SmallOpt = False,
                   as_json: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Read-only: memory, disk, access and software here against what the target needs."""
    _target(target)
    rep = _report(target, state, context=context, host=host, aiopslab_dir=aiopslab_dir, small=small)
    if as_json:
        print(json.dumps(rep.as_dict(), indent=2, default=str))
    else:
        _print_report(rep)
    if not rep.fits:
        raise typer.Exit(1)


def _require_fit(name: str, state: Path | None, **kw: Any) -> Any:
    rep = _report(name, state, **kw)
    if not rep.fits:
        _print_report(rep)
        _die(f"{name} does not fit here (see check above); nothing was started", 1)
    return rep


# ---------------------------------------------------------------- the clusters

def _disposable(state: Path | None, target: str, context: str | None, phrase: str | None) -> Any:
    from sre_kit.lab import DISPOSABLE_PHRASE, DisposableLab

    if not context:
        _die(f"{target} needs --context naming the disposable cluster (the current context is never used)")
    if phrase is None:
        console.print(f"This changes the cluster behind context [bold]{esc(context)}[/]. Use it only on a "
                      "throwaway cluster.")
        phrase = typer.prompt(f"Type '{DISPOSABLE_PHRASE}' to go on", default="", show_default=False)
    # every disposable target reuses the small Killercoda lab
    return DisposableLab(state_dir(state), context=context, say=_say, profile="killercoda", phrase=phrase)


def _kind_lab(state: Path | None) -> Any:
    from sre_kit.lab import Lab

    return Lab(state_dir(state), say=_say)


def _aiopslab(state: Path | None, checkout: Path | None) -> Any:
    from sre_kit.practice.aiopslab import AiopsLab

    if checkout is None:
        _die("aiopslab needs --aiopslab-dir (your AIOpsLab checkout)")
    return AiopsLab(state_dir(state), Path(checkout).expanduser())


@practice_app.command("up")
def practice_up(target: TargetArg, state: StateOpt = None, context: ContextOpt = None, confirm: ConfirmOpt = None,
                aiopslab_dir: AiopsOpt = None, small: SmallOpt = False) -> None:
    """Set the target up, only if `check` says it fits and only on a kit-made or confirmed-disposable cluster."""
    from sre_kit.lab import webhook_token_from_env

    t = _target(target)
    if t.access in ("ssh", "paste"):
        _die(f"{target} has nothing to set up: the kit is never installed there. "
             + ("Use `sre-kit host-check --ssh HOST`." if t.access == "ssh"
                else "Paste `sre-kit host-check --print-script` into its terminal."))
    _require_fit(target, state, context=context, aiopslab_dir=aiopslab_dir, small=small)
    if target == "lab":
        _calls(lambda: _kind_lab(state).up(webhook_token=webhook_token_from_env()))
    elif t.access == "disposable":
        lab = _disposable(state, target, context, confirm)
        rep = _calls(lambda: lab.up(webhook_token=webhook_token_from_env()))
        console.print(f"small lab is up in {rep.seconds:.0f}s; limits {rep.limits_bytes / 1024**2:.0f} MiB")
    elif target == "otel-demo":
        from sre_kit.practice.drivers import OtelDemoDriver

        _calls(lambda: OtelDemoDriver(_kind_lab(state)).up(small=small))
    elif target == "chaos-mesh":
        from sre_kit.practice.drivers import ChaosMeshDriver

        _calls(lambda: ChaosMeshDriver(_kind_lab(state)).up())
    elif target == "aiopslab":
        lab = _aiopslab(state, aiopslab_dir)
        _calls(lambda: (lab.check_commit(), lab.up()))
        console.print(f"kind cluster {lab_name()} is up; its kubeconfig is {esc(str(lab.kubeconfig))}")
    console.print(f"{target} is up. Next: sre-kit practice run {target}")


def lab_name() -> str:
    from sre_kit.practice.aiopslab import CLUSTER

    return CLUSTER


@practice_app.command("down")
def practice_down(target: TargetArg, state: StateOpt = None, context: ContextOpt = None, confirm: ConfirmOpt = None,
                  aiopslab_dir: AiopsOpt = None) -> None:
    """Remove what `up` made (kit-made or confirmed-disposable clusters only)."""
    t = _target(target)
    if t.impractical:
        _die(f"{target}: {t.impractical}")
    if t.access in ("ssh", "paste"):
        _die(f"{target}: nothing was set up there, so there is nothing to remove")
    if target == "lab":
        _calls(lambda: _kind_lab(state).down())
    elif t.access == "disposable":
        lab = _disposable(state, target, context, confirm)
        _calls(lab.down)
    elif target == "otel-demo":
        from sre_kit.practice.drivers import OtelDemoDriver

        _calls(lambda: OtelDemoDriver(_kind_lab(state)).down())
    elif target == "chaos-mesh":
        from sre_kit.practice.drivers import ChaosMeshDriver

        _calls(lambda: ChaosMeshDriver(_kind_lab(state)).down())
    elif target == "aiopslab":
        _calls(_aiopslab(state, aiopslab_dir).down)
    console.print(f"{target} is down.")


# ---------------------------------------------------------------- run

def _print_run(res: Any) -> None:
    mark = "[green]✓ PASS[/]" if res.passed else "[red]✗ MISS[/]"
    detect = f"{res.detected_after_s:.0f}s" if res.detected_after_s is not None else "not detected"
    change = {True: "change recorded", False: "no change recorded", None: "not a change"}[res.with_change]
    console.print(f"{mark} {esc(res.fault.key)} ({esc(change)}): detected {esc(detect)}; "
                  f"recovered {esc(str(res.recovered))}; Triage said: {esc(res.triage_said)}")


@practice_app.command("run")
def practice_run(
    target: TargetArg,
    fault: Annotated[Optional[str], typer.Option("--fault", help="The fault to run (see the target's list).")] = None,
    all_faults: Annotated[bool, typer.Option("--all", help="Run every fault the target can show, one at a time.")] = False,
    blind: Annotated[bool, typer.Option("--blind", help="Pick a fault at random and reveal it after Triage answers.")] = False,
    change: Annotated[Optional[bool], typer.Option(
        "--change/--no-change", help="otel-demo: record the flag change as a change event or not "
                                     "(default: both, one run each; blind: chosen at random).")] = None,
    detect_timeout: Annotated[int, typer.Option(help="Seconds to wait for detection.")] = 900,
    recover_timeout: Annotated[int, typer.Option(help="Seconds to wait for recovery.")] = 900,
    state: StateOpt = None, context: ContextOpt = None, confirm: ConfirmOpt = None, host: HostOpt = None,
    aiopslab_dir: AiopsOpt = None,
    problem: Annotated[Optional[list[str]], typer.Option("--problem", help="aiopslab: problem ids (repeatable).")] = None,
    kit_config: Annotated[Optional[Path], typer.Option(
        "--kit-config", help="aiopslab: the kit config that reads AIOpsLab's Prometheus.")] = None,
    import_file: Annotated[Optional[Path], typer.Option("--import", help="sadservers: the pasted host-check JSON.")] = None,
    scenario: Annotated[Optional[str], typer.Option(help="sadservers: the scenario's name.")] = None,
    found: Annotated[Optional[bool], typer.Option(
        "--found/--missed", help="sadservers: did the abnormal finding point at the real problem?")] = None,
) -> None:
    """Run faults and save each result (shown in tool 6, Verification, grouped by target)."""
    t = _target(target)
    if t.impractical:
        _die(f"{target}: {t.impractical}", 1)
    if blind and (fault or all_faults):
        _die("blind mode picks the fault itself: leave out --fault and --all")
    if target == "sadservers":
        _run_sadservers(state, import_file, scenario, found)
        return
    if target == "linux-vm":
        _run_vm(state, host, fault, blind)
        return
    if target == "aiopslab":
        _run_aiopslab(state, aiopslab_dir, problem or [], kit_config)
        return
    _require_fit(target, state, context=context)
    if not (fault or all_faults or blind):
        _die("pass --fault NAME, --all or --blind")
    results: list = []
    _calls(lambda: _run_cluster(target, state, context, confirm, fault, all_faults, blind, change,
                                detect_timeout, recover_timeout, results))
    misses = [r for r in results if not r.passed]
    console.print(f"{len(results) - len(misses)} passed, {len(misses)} missed; see tool 6, Verification")
    if misses:
        raise typer.Exit(1)


def _run_cluster(target: str, state: Path | None, context: str | None, confirm: str | None, fault: str | None,
                 all_faults: bool, blind: bool, change: bool | None, detect_timeout: int, recover_timeout: int,
                 results: list) -> None:
    import random

    from sre_kit.lab import lab_runtime
    from sre_kit.practice.drivers import ChaosMeshDriver, LabDriver, OtelDemoDriver, otel_config_path
    from sre_kit.practice.engine import Practice
    from sre_kit.runtime import Runtime

    t = TARGETS[target]
    forwards: Any = contextlib.nullcontext()
    if target == "lab":
        driver: Any = LabDriver(_kind_lab(state))
        rt = lab_runtime(state)
    elif t.access == "disposable":
        driver = LabDriver(_disposable(state, target, context, confirm), target=target)
        rt = lab_runtime(state, "killercoda")
    elif target == "otel-demo":
        driver = OtelDemoDriver(_kind_lab(state))
        forwards = driver.forwarding()
        rt = Runtime.open(state=state, config_path=otel_config_path())
    elif target == "chaos-mesh":
        driver = ChaosMeshDriver(_kind_lab(state))
        rt = lab_runtime(state)
    else:
        raise AssertionError(target)
    rng = random.SystemRandom()
    try:
        with forwards:
            p = Practice(driver, rt, say=_say, rng=rng, detect_timeout=detect_timeout,
                         recover_timeout=recover_timeout)
            keys: list[str | None]
            if blind:
                keys = [None]
            elif all_faults:
                keys = [f.key for f in driver.faults()]
            else:
                keys = [fault]
            for key in keys:
                variants: list[bool | None] = [change]
                fobj = next((f for f in driver.faults() if f.key == key), None)
                if blind:
                    variants = [change if change is not None else rng.choice([True, False])] \
                        if target == "otel-demo" else [None]
                elif fobj is not None and fobj.change_kind is not None and change is None and target == "otel-demo":
                    variants = [True, False]
                for v in variants:
                    res = p.run(fault=key, blind=blind, with_change=v)
                    _print_run(res)
                    results.append(res)
    finally:
        rt.close()


def _run_vm(state: Path | None, host: str | None, fault: str | None, blind: bool) -> None:
    from sre_kit.practice.hostcheck import VM_FAULTS, VmPractice
    from sre_kit.store import IncidentStore

    if not host:
        _die("linux-vm needs --host (an SSH host from your own SSH setup)")
    if not (fault or blind):
        _die("pass --fault (" + ", ".join(f.key for f in VM_FAULTS) + ") or --blind")
    _require_fit("linux-vm", state, host=host)
    store = IncidentStore(state_dir(state) / "incidents.db")
    try:
        run = _calls(lambda: VmPractice(host, store, say=_say).run(fault, blind=blind))
    finally:
        store.close()
    if not run.passed:
        raise typer.Exit(1)


def _run_sadservers(state: Path | None, import_file: Path | None, scenario: str | None, found: bool | None) -> None:
    from sre_kit.practice.hostcheck import HostCheckError, analyze, parse, render_text
    from sre_kit.store import IncidentStore

    if import_file is None or scenario is None or found is None:
        _die("sadservers needs --import FILE (the pasted host-check JSON), --scenario NAME and --found or --missed")
    if not _SCENARIO.match(scenario or ""):
        _die("--scenario: letters, digits, spaces, dots, dashes and underscores only")
    try:
        report = parse(Path(import_file).read_text(errors="replace"))
    except (OSError, HostCheckError) as e:
        _die(f"cannot read {import_file}: {e}")
        return
    findings = analyze(report)
    console.print(esc(render_text(report)), highlight=False)
    said = "; ".join(f"{f.what}: {f.value}" for f in findings) or "nothing abnormal"
    store = IncidentStore(state_dir(state) / "incidents.db")
    try:
        store.save_practice_run(
            target="sadservers", version=f"scenario {scenario}", fault=scenario, blind=False, with_change=None,
            detected_after_s=None, triage_said=said,
            true_cause="withheld: SadServers solutions are never stored", recovered=None, passed=bool(found),
            data={"group": "host", "service": report.host, "findings": [f.what for f in findings],
                  "judged_by": "you, after solving it on SadServers"})
    finally:
        store.close()
    console.print(("[green]✓ PASS[/]" if found else "[red]✗ MISS[/]")
                  + " saved (the solution is not stored)")


def _run_aiopslab(state: Path | None, checkout: Path | None, problems: list[str], kit_config: Path | None) -> None:
    import shutil

    from sre_kit.practice.aiopslab import connector_path, parse_connector_output, plan
    from sre_kit.store import IncidentStore

    if not problems:
        _die("aiopslab needs --problem ID (repeatable), from AIOpsLab's problem registry")
    if kit_config is None:
        _die("aiopslab needs --kit-config: a kit config whose Prometheus is AIOpsLab's (see DECISIONS.md)")
    _require_fit("aiopslab", state, aiopslab_dir=checkout)
    lab = _aiopslab(state, checkout)
    head = _calls(lab.check_commit)
    if not lab.exists():
        _die("the kind cluster sre-kit-aiopslab isn't there: run `sre-kit practice up aiopslab` first", 1)
    run, skipped = plan(problems)
    for pid, why in skipped:
        console.print(f"[dim]skipped[/] {esc(pid)}: {esc(why)}")
    if not run:
        _die("no problem of a supported type (detection, localization)", 1)
    kit_bin = shutil.which("sre-kit") or sys.argv[0]
    env = {**_safe_env(), **lab.env(kit_bin, Path(kit_config).resolve())}
    proc = subprocess.run(["poetry", "run", "python", str(connector_path()), *run], cwd=lab.checkout, env=env,
                          capture_output=True, text=True, timeout=3600)
    rows = parse_connector_output(proc.stdout)
    store = IncidentStore(state_dir(state) / "incidents.db")
    try:
        for row in rows:
            results = row.get("results") or {}
            # AIOpsLab's own grade, unchanged
            success = results.get("success") if isinstance(results, dict) else None
            store.save_practice_run(
                target="aiopslab", version=f"AIOpsLab {head[:7]}", fault=str(row.get("pid")), blind=False,
                with_change=None, detected_after_s=None, triage_said=str(row.get("reply") or row.get("skipped")),
                true_cause="graded by AIOpsLab", recovered=None, passed=bool(success),
                data={"group": row.get("task") or "", "service": "", "aiopslab_results": results,
                      "tried": len(run), "skipped": [list(s) for s in skipped]})
            console.print(f"{esc(str(row.get('pid')))}: AIOpsLab results {esc(json.dumps(results, default=str))}")
    finally:
        store.close()
    console.print(f"AIOpsLab {esc(head[:7])}: {len(rows)} of {len(run)} tried problems reported; "
                  f"{len(skipped)} skipped")
    if proc.returncode != 0:
        _die(f"the connector exited {proc.returncode}: {(proc.stderr or '').strip()[-400:]}", 1)


def _safe_env() -> dict[str, str]:
    import os

    keep = ("PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "SHELL")
    return {k: v for k, v in os.environ.items() if k in keep}


@practice_app.command("answer")
def practice_answer(config: Annotated[Path, typer.Option("--config", help="The kit config to read.")],
                    state: StateOpt = None) -> None:
    """Read-only: the kit's current answer as JSON (used by the AIOpsLab connector)."""
    from sre_kit.models import utcnow
    from sre_kit.practice.aiopslab import kit_answer
    from sre_kit.runtime import Runtime

    rt = Runtime.open(state=state, config_path=config, no_llm=True)
    try:
        answer = kit_answer(rt.signal_engine().evaluate(utcnow()))
    finally:
        rt.close()
    if not answer["checks_with_data"]:
        # "nothing fires" would be a claim the kit can't make: every check is Unknown
        _die(f"no check has data ({answer['unknown_checks']} Unknown or not configured); no answer is given", 1)
    print(json.dumps(answer))


# ---------------------------------------------------------------- host-check

def host_check(
    print_script: Annotated[bool, typer.Option("--print-script", help="Print the read-only script to paste.")] = False,
    ssh: Annotated[Optional[str], typer.Option("--ssh", help="Run it on this host over SSH (read-only).")] = None,
    import_file: Annotated[Optional[Path], typer.Option("--import", help="Read the JSON the script printed.")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print the findings as JSON.")] = False,
) -> None:
    """A read-only host check: the script, over SSH, or from its pasted JSON. It never claims the cause."""
    from sre_kit.practice.hostcheck import SCRIPT, HostCheckError, analyze, parse, render_text, run_over_ssh

    if sum(bool(x) for x in (print_script, ssh, import_file)) != 1:
        _die("pass exactly one of --print-script, --ssh HOST or --import FILE")
    if print_script:
        sys.stdout.write(SCRIPT)
        return
    try:
        report = run_over_ssh(ssh) if ssh else parse(Path(import_file).read_text(errors="replace"))  # type: ignore[arg-type]
    except (OSError, HostCheckError) as e:
        _die(str(e), 1)
        return
    if as_json:
        print(json.dumps({"host": report.host, "findings": [f.__dict__ for f in analyze(report)]}, indent=2))
    else:
        console.print(esc(render_text(report)), highlight=False)
