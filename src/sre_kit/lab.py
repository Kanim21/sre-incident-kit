"""The kind lab: ``sre-kit lab up | break <signal> | down | prove``.

Every command works only on a kind cluster named ``sre-kit-lab``. The kit never reads or
changes your own kubeconfig. It keeps its own file at ``<state-dir>/lab/kubeconfig``,
written by ``kind`` for that one cluster, and passes ``--kubeconfig`` and ``--context`` to
every ``kubectl`` call. Before any change, :meth:`Lab.guard` checks five things:

* kind lists a cluster named ``sre-kit-lab``;
* the kit's kubeconfig has exactly one context, ``kind-sre-kit-lab``;
* that context's API server is on this machine (loopback);
* the cluster's only node is ``sre-kit-lab-control-plane``;
* no other context was asked for.

Any other cluster or context is refused, whatever ``KUBECONFIG`` or the current context says.

Every external program runs through an injected :data:`Runner`, so tests use a fake one
and never start kind, Docker or kubectl.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from sre_kit.models import utcnow
from sre_kit.paths import pack_dir

CLUSTER = "sre-kit-lab"
CONTEXT = f"kind-{CLUSTER}"
NODE = f"{CLUSTER}-control-plane"
NAMESPACE = "sre-kit-lab"
IMAGE = "sre-kit-sample:0.1.0"
ENVIRONMENT = CONTEXT  # what a proof records as the place it was proven
TRACKS = ("sample-stable", "sample-canary")
WEBHOOK_SECRET = "sre-kit-webhook"


@dataclass
class Result:
    returncode: int
    stdout: str = ""
    stderr: str = ""


#: Runs ``argv`` (never through a shell), optionally feeding ``stdin``.
Runner = Callable[[Sequence[str], str | None], Result]


def subprocess_runner(argv: Sequence[str], stdin: str | None = None) -> Result:
    p = subprocess.run(list(argv), input=stdin, capture_output=True, text=True, check=False)
    return Result(p.returncode, p.stdout, p.stderr)


class LabRefused(Exception):
    """The guard refused: the target is not the kit's own kind cluster."""


class LabError(Exception):
    """A lab step failed (the message says which, and why)."""


@dataclass(frozen=True)
class Break:
    """How ``lab break <signal>`` breaks the sample service, and the tile that must fire."""

    signal: str
    how: str
    #: kubectl argument lists, run with ``-n sre-kit-lab``
    steps: tuple[tuple[str, ...], ...] = ()
    #: why this signal cannot be broken in the lab (then it is skipped, never faked)
    skip: str | None = None


def _set_mode(mode: str, tracks: Sequence[str] = TRACKS) -> tuple[tuple[str, ...], ...]:
    return tuple(("set", "env", f"deployment/{t}", f"SAMPLE_MODE={mode}") for t in tracks)


BREAKS: dict[str, Break] = {b.signal: b for b in (
    Break("errors", "both tracks answer 500 (SAMPLE_MODE=failing)", _set_mode("failing")),
    Break("latency", "both tracks answer slowly (SAMPLE_MODE=slow)", _set_mode("slow")),
    Break("traffic", "the load generator stops (sample-load scaled to 0)",
          (("scale", "deployment/sample-load", "--replicas=0"),)),
    Break("saturation", "both tracks grow memory until the OOM killer stops them (SAMPLE_MODE=oom)",
          _set_mode("oom")),
    Break("canary", "only the canary fails (SAMPLE_MODE=failing on sample-canary)",
          _set_mode("failing", ("sample-canary",))),
    Break("telemetry", "both tracks stop serving /metrics (SAMPLE_MODE=silent)", _set_mode("silent")),
    Break("logs_traces", "both tracks log errors and send error spans (SAMPLE_MODE=failing)",
          _set_mode("failing")),
    Break("probes", "both tracks are scaled to 0, so the health probe fails",
          tuple(("scale", f"deployment/{t}", "--replicas=0") for t in TRACKS)),
    Break("control_plane", "", skip="the lab has no Argo CD, so there is no sync or health to break"),
)}


def is_loopback_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"} or host.startswith("127.")


@dataclass
class Lab:
    state: Path
    runner: Runner = subprocess_runner
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    say: Callable[[str], None] = print
    pack: Path = field(default_factory=pack_dir)
    #: a context the user asked for; anything but kind-sre-kit-lab is refused
    context: str | None = None

    @property
    def kubeconfig(self) -> Path:
        return self.state / "lab" / "kubeconfig"

    # -- running programs -------------------------------------------------------------

    def run(self, argv: Sequence[str], *, stdin: str | None = None, check: bool = True,
            quiet: bool = False) -> Result:
        if not quiet:
            self.say("$ " + " ".join(argv))
        try:
            r = self.runner(argv, stdin)
        except FileNotFoundError as e:
            raise LabError(f"{argv[0]} is not installed ({e})") from e
        if check and r.returncode != 0:
            raise LabError(f"{' '.join(argv[:3])} failed (exit {r.returncode}): {(r.stderr or r.stdout).strip()[:500]}")
        return r

    def kubectl(self, *args: str, stdin: str | None = None, check: bool = True, quiet: bool = False,
                namespaced: bool = True) -> Result:
        argv = ["kubectl", "--kubeconfig", str(self.kubeconfig), "--context", CONTEXT]
        if namespaced:
            argv += ["-n", NAMESPACE]
        return self.run([*argv, *args], stdin=stdin, check=check, quiet=quiet)

    # -- the guard ----------------------------------------------------------------------

    def _check_context_option(self) -> None:
        if self.context is not None and self.context != CONTEXT:
            raise LabRefused(f"refusing context {self.context!r}: the lab runs only on {CONTEXT!r}")

    def cluster_exists(self) -> bool:
        r = self.run(["kind", "get", "clusters"], quiet=True)
        return CLUSTER in r.stdout.split()

    def check_kubeconfig(self) -> str:
        """The kit's kubeconfig must hold one context, kind-sre-kit-lab, on a loopback server."""
        try:
            doc = yaml.safe_load(self.kubeconfig.read_text()) or {}
        except (OSError, yaml.YAMLError) as e:
            raise LabRefused(f"cannot read the lab kubeconfig {self.kubeconfig}: {e}") from e
        contexts = [c.get("name") for c in doc.get("contexts") or []]
        if contexts != [CONTEXT]:
            raise LabRefused(f"the lab kubeconfig must hold only {CONTEXT!r}, found {contexts}")
        ctx = (doc["contexts"][0].get("context") or {})
        clusters = {c.get("name"): c.get("cluster") or {} for c in doc.get("clusters") or []}
        server = str(clusters.get(ctx.get("cluster"), {}).get("server", ""))
        if not is_loopback_url(server):
            raise LabRefused(f"refusing {CONTEXT!r}: its API server {server!r} is not on this machine")
        return server

    def guard(self) -> str:
        """Refuse unless the target is the kit's own kind cluster; return its API server."""
        self._check_context_option()
        if not self.cluster_exists():
            raise LabRefused(f"there is no kind cluster named {CLUSTER!r} (run `sre-kit lab up`)")
        self.kubeconfig.parent.mkdir(parents=True, exist_ok=True)
        self.run(["kind", "export", "kubeconfig", "--name", CLUSTER, "--kubeconfig", str(self.kubeconfig)],
                 quiet=True)
        server = self.check_kubeconfig()
        nodes = self.kubectl("get", "nodes", "-o", "name", quiet=True, namespaced=False).stdout.split()
        if nodes != [f"node/{NODE}"]:
            raise LabRefused(f"refusing {CONTEXT!r}: expected only node/{NODE}, found {nodes}")
        return server

    # -- commands -------------------------------------------------------------------------

    def preflight(self, *tools: str) -> None:
        missing = [t for t in tools if shutil.which(t) is None]
        if missing and self.runner is subprocess_runner:
            raise LabError(f"not installed: {', '.join(missing)}")

    def up(self, *, webhook_token: str | None = None) -> None:
        self._check_context_option()
        self.preflight("kind", "kubectl", "docker")
        self.kubeconfig.parent.mkdir(parents=True, exist_ok=True)
        if not self.cluster_exists():
            self.run(["kind", "create", "cluster", "--name", CLUSTER, "--config", str(self.pack / "kind" / "cluster.yaml"),
                      "--kubeconfig", str(self.kubeconfig), "--wait", "120s"])
        self.guard()
        self.run(["docker", "build", "-t", IMAGE, str(self.pack / "sample-service")])
        self.run(["kind", "load", "docker-image", IMAGE, "--name", CLUSTER])
        self.apply()
        if webhook_token:
            self.kubectl("apply", "-f", "-", stdin=json.dumps(secret_manifest(webhook_token)))
            self.say(f"created Secret {WEBHOOK_SECRET} from $SRE_KIT_WEBHOOK_TOKEN")
        else:
            self.say(f"$SRE_KIT_WEBHOOK_TOKEN is not set: Alertmanager runs without the {WEBHOOK_SECRET} Secret "
                     "and its webhook posts are refused by `sre-kit serve`")
        self.kubectl("wait", "--for=condition=Available", "deployment", "--all", "--timeout=300s")

    def apply(self) -> None:
        """Apply the lab overlay; this also undoes every ``lab break``."""
        self.kubectl("apply", "-k", str(self.pack / "overlays" / "lab"), namespaced=False)

    def break_(self, signal: str) -> Break:
        b = BREAKS.get(signal)
        if b is None:
            raise LabError(f"unknown signal {signal!r}; one of {', '.join(BREAKS)}")
        if b.skip:
            raise LabError(f"{signal} cannot be broken in the lab: {b.skip}")
        self.guard()
        self.apply()  # one break at a time: start from the overlay
        for step in b.steps:
            self.kubectl(*step)
        return b

    def restore(self) -> None:
        self.guard()
        self.apply()
        self.kubectl("wait", "--for=condition=Available", "deployment", "--all", "--timeout=300s", check=False)

    def down(self) -> None:
        self._check_context_option()
        if not self.cluster_exists():
            self.say(f"no kind cluster named {CLUSTER!r}; nothing to delete")
            return
        self.run(["kind", "delete", "cluster", "--name", CLUSTER, "--kubeconfig", str(self.kubeconfig)])


def secret_manifest(token: str) -> dict[str, Any]:
    """The webhook token Secret, passed to kubectl on stdin, never on the command line."""
    return {"apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": WEBHOOK_SECRET, "namespace": NAMESPACE},
            "type": "Opaque", "data": {"token": base64.b64encode(token.encode()).decode()}}


def lab_config_path() -> Path:
    return pack_dir() / "lab" / "sre-kit-lab.yaml"


# ---------------------------------------------------------------------------
# lab prove
# ---------------------------------------------------------------------------

#: Evaluates the Detection tiles now: {group: (state, detail)}. The same code the
#: Detection dashboard uses (SignalEngine.evaluate + summarize).
Tiles = Callable[[], dict[str, tuple[str, str]]]


@dataclass
class ProofResult:
    signal: str
    ok: bool
    detail: dict[str, Any]
    reason: str = ""


def engine_tiles(rt: Any) -> Tiles:
    from sre_kit.signals import summarize

    def tiles() -> dict[str, tuple[str, str]]:
        out: dict[str, tuple[str, str]] = {}
        for g in summarize(rt.signal_engine().evaluate(utcnow())):
            w = g.worst
            if w is None:
                detail = "no checks"
            else:
                detail = f"{w.title} ({w.service}): {w.value_text()}" + (f", {w.reason}" if w.reason else "")
            out[g.group] = (g.state, detail)
        return out
    return tiles


def prove(lab: Lab, tiles: Tiles, record: Callable[[str, dict[str, Any]], None], *,
          signals: Sequence[str] | None = None, fire_timeout: float = 900, recover_timeout: float = 900,
          poll: float = 15) -> list[ProofResult]:
    """Break each signal in turn, wait for its tile to fire, restore, wait for it to recover.

    A signal is recorded as proven only when all of these hold:

    * its tile was not firing before the break;
    * the tile fired;
    * the tile stopped firing after the restore.

    Unknown before the break is a failure, not a pass. Signals the lab can't break are
    reported as skipped and never recorded.
    """
    results: list[ProofResult] = []
    lab.guard()
    for signal in signals or list(BREAKS):
        b = BREAKS.get(signal)
        if b is None:
            results.append(ProofResult(signal, False, {}, f"unknown signal; one of {', '.join(BREAKS)}"))
            continue
        if b.skip:
            results.append(ProofResult(signal, False, {"skipped": True}, f"skipped: {b.skip}"))
            continue
        lab.say(f"-- {signal}: {b.how}")
        state, detail = tiles().get(signal, ("unknown", "no tile"))
        if state == "firing":
            results.append(ProofResult(signal, False, {}, f"already firing before the break ({detail})"))
            continue
        if state in ("unknown", "not_configured"):
            results.append(ProofResult(signal, False, {}, f"{state} before the break: {detail}"))
            continue
        started = datetime.now().astimezone()
        try:
            lab.break_(signal)
            fired = _wait(lab, tiles, signal, lambda s: s == "firing", fire_timeout, poll)
        finally:
            lab.restore()
        if fired is None:
            results.append(ProofResult(signal, False, {}, f"the {signal} tile did not fire within {fire_timeout:.0f}s"))
            continue
        recovered = _wait(lab, tiles, signal, lambda s: s in ("healthy", "warning"), recover_timeout, poll)
        if recovered is None:
            results.append(ProofResult(signal, False, {"fired_after_s": fired[0]},
                                       f"the {signal} tile fired but did not recover within {recover_timeout:.0f}s"))
            continue
        detail_out = {"break": b.how, "started": started.isoformat(timespec="seconds"),
                      "fired_after_s": fired[0], "fired_with": fired[1],
                      "recovered_after_s": recovered[0], "recovered_state": recovered[2]}
        record(signal, detail_out)
        results.append(ProofResult(signal, True, detail_out))
    return results


def rollout_signals() -> list[str]:
    """Signals whose break is a new rollout (an env change), so a rollout undo can fix it."""
    return [k for k, b in BREAKS.items() if not b.skip and b.steps and all(st[:2] == ("set", "env") for st in b.steps)]


def _revision(lab: Lab, deployment: str) -> str:
    out = lab.kubectl("get", f"deployment/{deployment}", "-o",
                      "jsonpath={.metadata.annotations.deployment\\.kubernetes\\.io/revision}", quiet=True).stdout.strip()
    if not out.isdigit():
        raise LabError(f"couldn't read the revision of deployment/{deployment} (got {out!r})")
    return out


def recover(lab: Lab, tiles: Tiles, record: Callable[[str, dict[str, Any]], None], signal: str, *,
            config: Any, confirm: Callable[[list[str]], bool], fire_timeout: float = 900,
            recover_timeout: float = 900, poll: float = 15) -> ProofResult:
    """Break a signal with a rollout, then fix it with Stage 3's own rollback and prove recovery.

    1. The tile must not be firing (or Unknown) before the break.
    2. Each deployment's revision is read, then the break rolls out a bad version.
    3. Once the tile fires, Stage 3 builds the rollback command for that change and checks
       it against the lab config, exactly as it would for a real incident.
    4. A person confirms the exact commands (every time, with no way to skip it), and they
       run through the lab's guarded kubectl, only in kind-sre-kit-lab.
    5. Proven only if the tile stops firing. On any failure the overlay is re-applied.
    """
    from sre_kit.models import ChangeEvent, ChangeKind
    from sre_kit.stages.s3_mitigate import rollback_command, validate_command

    if signal not in rollout_signals():
        raise LabError(f"recover works on signals broken by a rollout: {', '.join(rollout_signals())}. "
                       f"{signal!r} is not one of them")
    b = BREAKS[signal]
    lab.guard()
    state, detail = tiles().get(signal, ("unknown", "no tile"))
    if state == "firing":
        return ProofResult(signal, False, {}, f"already firing before the break ({detail})")
    if state in ("unknown", "not_configured"):
        return ProofResult(signal, False, {}, f"{state} before the break: {detail}")
    lab.say(f"-- {signal}: {b.how}")
    lab.apply()
    deployments = [st[2].split("/", 1)[1] for st in b.steps]
    revisions = {d: _revision(lab, d) for d in deployments}
    started = datetime.now().astimezone()
    done = False
    try:
        for step in b.steps:
            lab.kubectl(*step)
        fired = _wait(lab, tiles, signal, lambda s: s == "firing", fire_timeout, poll)
        if fired is None:
            return ProofResult(signal, False, {}, f"the {signal} tile did not fire within {fire_timeout:.0f}s")
        commands: list[tuple[str, str, str]] = []
        for d, rev in revisions.items():
            change = ChangeEvent(id=f"lab-{signal}-{d}", timestamp=utcnow(), source="kubectl", service="sample",
                                 kind=ChangeKind.DEPLOY, diff_summary=b.how,
                                 metadata={"deployment": d, "namespace": NAMESPACE, "previous_revision": rev})
            cmd, why = rollback_command(change)
            if not cmd:
                return ProofResult(signal, False, {}, f"Stage 3 has no rollback for deployment/{d}: {why}")
            try:
                validate_command(cmd, config)
            except ValueError as exc:
                return ProofResult(signal, False, {}, f"Stage 3 refused {cmd!r}: {exc}")
            commands.append((cmd, d, rev))
        if not confirm([c for c, _, _ in commands]):
            return ProofResult(signal, False, {}, "not confirmed: nothing was rolled back")
        t0 = lab.clock()
        for _cmd, d, rev in commands:
            lab.kubectl("rollout", "undo", f"deployment/{d}", f"--to-revision={rev}")
        for _cmd, d, _rev in commands:
            lab.kubectl("rollout", "status", f"deployment/{d}", "--timeout=300s", check=False)
        recovered = _wait(lab, tiles, signal, lambda s: s in ("healthy", "warning"), recover_timeout, poll)
        if recovered is None:
            return ProofResult(signal, False, {"fired_after_s": fired[0]},
                               f"rolled back, but the {signal} tile did not recover within {recover_timeout:.0f}s")
        out = {"break": b.how, "started": started.isoformat(timespec="seconds"), "fired_after_s": fired[0],
               "fired_with": fired[1], "commands": [c for c, _, _ in commands],
               "recovered_after_s": int(lab.clock() - t0), "recovered_state": recovered[2]}
        record(signal, out)
        done = True
        return ProofResult(signal, True, out)
    finally:
        if not done:
            lab.restore()


def _wait(lab: Lab, tiles: Tiles, signal: str, done: Callable[[str], bool], timeout: float,
          poll: float) -> tuple[int, str, str] | None:
    """Poll the tile until ``done(state)``; return (seconds, detail, state) or None on timeout."""
    start = lab.clock()
    while True:
        state, detail = tiles().get(signal, ("unknown", "no tile"))
        elapsed = lab.clock() - start
        if done(state):
            return int(elapsed), detail, state
        if elapsed >= timeout:
            return None
        lab.sleep(poll)


def lab_runtime(state: Path | None) -> Any:
    """The kit runtime on the lab config, refusing a config whose Prometheus is not on this machine."""
    from sre_kit.runtime import Runtime

    rt = Runtime.open(state=state, config_path=lab_config_path())
    if not rt.prometheus_url or not is_loopback_url(rt.prometheus_url):
        raise LabRefused(f"the lab config's Prometheus {rt.prometheus_url!r} is not on this machine")
    return rt


def webhook_token_from_env() -> str | None:
    return os.environ.get("SRE_KIT_WEBHOOK_TOKEN") or None
