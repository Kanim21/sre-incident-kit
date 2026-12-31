"""How each cluster target is set up, broken and cleaned up.

Every driver works only on the kit's own kind cluster ``sre-kit-lab`` (through
:class:`sre_kit.lab.Lab`'s guard), or on a disposable cluster that passed
:class:`sre_kit.lab.DisposableLab`'s guard. All commands go through the lab's runner, so
tests use fakes. Undo steps run even when a run is interrupted; anything that must be put
back after a crash (the OpenTelemetry Demo's flag file) is saved first.
"""

from __future__ import annotations

import json
import secrets
import subprocess
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from sre_kit.lab import BREAKS, CONTEXT, NAMESPACE, DisposableLab, Lab, LabError, LabRefused
from sre_kit.models import ChangeKind
from sre_kit.paths import pack_dir
from sre_kit.practice.engine import Fault
from sre_kit.practice.targets import CHAOS_MESH, OTEL_APP, OTEL_CHART

# ---------------------------------------------------------------------------
# lab, killercoda, iximiuz, kodekloud: the lab's own breaks
# ---------------------------------------------------------------------------

LAB_SERVICE = "sample"


@contextmanager
def _hushed(lab: Lab, quiet: bool) -> Iterator[None]:
    say = lab.say
    if quiet:
        lab.say = lambda _m: None
    try:
        yield
    finally:
        lab.say = say


@dataclass
class LabDriver:
    """The lab's own ``lab break`` faults (also on a disposable cluster with the small lab)."""

    lab: Lab
    target: str = "lab"
    quiet: bool = False

    def version(self) -> str:
        if isinstance(self.lab, DisposableLab):
            return f"sre-kit small lab ({self.lab.profile} profile) on {self.lab.context}"
        return f"sre-kit lab on {CONTEXT}"

    def faults(self) -> list[Fault]:
        return [Fault(b.signal, f"lab break {b.signal}: {b.how}", LAB_SERVICE, b.signal, b.how)
                for b in BREAKS.values() if not b.skip]

    def guard(self) -> None:
        self.lab.guard()

    def inject(self, fault: Fault) -> None:
        with _hushed(self.lab, self.quiet):
            self.lab.break_(fault.key)

    def undo(self, fault: Fault) -> None:
        with _hushed(self.lab, self.quiet):
            self.lab.restore()


# ---------------------------------------------------------------------------
# port-forwards the kit starts and stops itself
# ---------------------------------------------------------------------------

Spawner = Callable[[Sequence[str]], Any]  # returns something with .terminate() and .wait()


def popen_spawner(argv: Sequence[str]) -> subprocess.Popen[bytes]:
    return subprocess.Popen(list(argv), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # noqa: S603


@contextmanager
def port_forwards(lab: Lab, namespace: str, forwards: Sequence[tuple[str, int, int]],
                  spawn: Spawner = popen_spawner, settle: Callable[[], None] | None = None) -> Iterator[None]:
    """``kubectl port-forward`` on 127.0.0.1 for the run, stopped afterwards (by the process the kit started)."""
    lab.guard()
    procs = []
    try:
        for svc, local, remote in forwards:
            procs.append(spawn(["kubectl", "--kubeconfig", str(lab.kubeconfig), "--context", CONTEXT, "-n", namespace,
                                "port-forward", "--address", "127.0.0.1", f"svc/{svc}", f"{local}:{remote}"]))
        if settle:
            settle()
        yield
    finally:
        for p in procs:
            p.terminate()
            try:
                p.wait(timeout=10)
            except Exception:  # noqa: BLE001
                p.kill()


# ---------------------------------------------------------------------------
# otel-demo: the demo's own feature flags, one at a time
# ---------------------------------------------------------------------------

OTEL_NAMESPACE = "otel-demo"
OTEL_RELEASE = "otel-demo"
OTEL_REPO = "https://open-telemetry.github.io/opentelemetry-helm-charts"
FLAGD_CONFIGMAP = "flagd-config"
FLAGD_DEPLOYMENT = "flagd"
#: (local port, service, service port): the demo's Prometheus, its frontend proxy (Jaeger
#: is under /jaeger/ui there) and OpenSearch
OTEL_FORWARDS = (("prometheus", 39091, 9090), ("frontend-proxy", 38080, 8080), ("opensearch", 39200, 9200))


@dataclass(frozen=True)
class Flag:
    name: str
    service: str
    group: str
    what: str
    #: variants to switch to, in order of preference (the first one the flag defines is used)
    variants: tuple[str, ...] = ("on",)


#: the demo's documented fault flags the kit drives. Left out, and why (also in DECISIONS.md):
#: loadGeneratorFloodHomepage raises traffic, and the kit's traffic check looks for drops;
#: productCatalogFailure's targeting never selects "on" as published; kafkaConsumerDead and
#: kafkaQueueProblems hit fraud-detection, which has no server spans (and is off in the
#: small profile); imageSlowLoad slows images in the browser, which no server metric sees.
OTEL_FLAGS: tuple[Flag, ...] = (
    Flag("paymentFailure", "payment", "errors", "payment charges fail", ("100%", "on")),
    Flag("paymentUnreachable", "checkout", "errors", "checkout can't reach the payment service"),
    Flag("cartFailure", "cart", "errors", "cart operations fail", ("on", "100%")),
    Flag("adFailure", "ad", "errors", "the ad service fails requests"),
    Flag("adManualGc", "ad", "latency", "the ad service runs full garbage collections"),
    Flag("recommendationCacheFailure", "recommendation", "latency", "the recommendation cache leaks and slows down"),
    Flag("intlShippingSlowdown", "shipping", "latency", "international shipping quotes are slow"),
    Flag("adHighCpu", "ad", "saturation", "the ad service burns CPU"),
    Flag("emailMemoryLeak", "email", "saturation", "the email service leaks memory", ("10000x", "1000x", "100x")),
    Flag("failedReadinessProbe", "cart", "saturation", "cart's readiness probe fails"),
    Flag("valkeyMemoryPressure", "cart", "saturation", "the cart's Valkey store runs short of memory"),
)


def otel_config_path() -> Path:
    return pack_dir() / "otel-demo" / "sre-kit-otel-demo.yaml"


@dataclass
class OtelDemoDriver:
    lab: Lab
    target: str = "otel-demo"
    quiet: bool = False
    _variant: dict[str, str] = field(default_factory=dict)

    @property
    def saved(self) -> Path:
        return self.lab.state / "practice" / "otel-demo-flagd.json"

    def helm(self, *args: str, check: bool = True, quiet: bool = False) -> Any:
        return self.lab.run(["helm", *args, "--kubeconfig", str(self.lab.kubeconfig), "--kube-context", CONTEXT],
                            check=check, quiet=quiet or self.quiet)

    def kubectl(self, *args: str, stdin: str | None = None, check: bool = True) -> Any:
        return self.lab.kubectl("-n", OTEL_NAMESPACE, *args, stdin=stdin, check=check, quiet=self.quiet,
                                namespaced=False)

    # -- set up and clean up -------------------------------------------------------

    def up(self, *, small: bool = False) -> None:
        self.lab.guard()
        args = ["upgrade", "--install", OTEL_RELEASE, "opentelemetry-demo", "--repo", OTEL_REPO, "--version", OTEL_CHART,
                "--namespace", OTEL_NAMESPACE, "--create-namespace", "--wait", "--timeout", "15m"]
        if small:
            args += ["-f", str(pack_dir() / "otel-demo" / "values-small.yaml")]
        self.helm(*args)

    def down(self) -> None:
        self.lab.guard()
        self.restore_saved()
        self.helm("uninstall", OTEL_RELEASE, "--namespace", OTEL_NAMESPACE, "--wait", check=False)
        self.lab.kubectl("delete", "namespace", OTEL_NAMESPACE, "--ignore-not-found", "--wait=false", namespaced=False)

    def installed(self) -> dict[str, Any] | None:
        r = self.helm("list", "--namespace", OTEL_NAMESPACE, "-o", "json", check=False, quiet=True)
        try:
            rows = json.loads(r.stdout or "[]")
        except json.JSONDecodeError:
            return None
        return next((x for x in rows if x.get("name") == OTEL_RELEASE), None)

    # -- the driver protocol ------------------------------------------------------

    def version(self) -> str:
        rel = self.installed() or {}
        return (f"OpenTelemetry Demo {rel.get('app_version') or OTEL_APP} "
                f"({rel.get('chart') or 'opentelemetry-demo-' + OTEL_CHART})")

    def faults(self) -> list[Fault]:
        return [Fault(f.name, f"feature flag {f.name}: {f.what}", f.service, f.group, f.what,
                      change_kind=ChangeKind.FEATURE_FLAG, change_source="feature_flag",
                      change_diff=f"flagd: {f.name} defaultVariant off -> on") for f in OTEL_FLAGS]

    def guard(self) -> None:
        self.lab.guard()
        if self.installed() is None:
            raise LabRefused(f"the OpenTelemetry Demo is not installed in {CONTEXT} (run `sre-kit practice up otel-demo`)")
        self.restore_saved()  # a run that was interrupted leaves its saved flags behind

    def _flags(self) -> tuple[str, dict[str, Any]]:
        r = self.kubectl("get", "configmap", FLAGD_CONFIGMAP, "-o", "json")
        data = (json.loads(r.stdout).get("data") or {})
        keys = [k for k in data if k.endswith(".json")]
        if len(keys) != 1:
            raise LabError(f"expected one .json key in ConfigMap {FLAGD_CONFIGMAP}, found {sorted(data)}")
        return keys[0], json.loads(data[keys[0]])

    def _write(self, key: str, doc: dict[str, Any] | str) -> None:
        text = doc if isinstance(doc, str) else json.dumps(doc, indent=2)
        self.kubectl("patch", "configmap", FLAGD_CONFIGMAP, "--type", "merge", "-p",
                     json.dumps({"data": {key: text}}))
        # flagd reads a copy made by its init container at start, so it is restarted
        self.kubectl("rollout", "restart", f"deployment/{FLAGD_DEPLOYMENT}")
        self.kubectl("rollout", "status", f"deployment/{FLAGD_DEPLOYMENT}", "--timeout=180s")

    def inject(self, fault: Fault) -> None:
        key, doc = self._flags()
        flag = (doc.get("flags") or {}).get(fault.key)
        if not isinstance(flag, dict):
            raise LabError(f"flag {fault.key} is not defined in this version of the demo")
        spec = next(f for f in OTEL_FLAGS if f.name == fault.key)
        variant = next((v for v in spec.variants if v in (flag.get("variants") or {})), None)
        if variant is None:
            raise LabError(f"flag {fault.key} has none of the variants {list(spec.variants)}")
        if not self.saved.exists():
            self.saved.parent.mkdir(parents=True, exist_ok=True)
            self.saved.write_text(json.dumps({"key": key, "doc": doc}))
        flag["defaultVariant"] = variant
        self._variant[fault.key] = variant
        self._write(key, doc)

    def undo(self, fault: Fault) -> None:
        self.restore_saved()

    def restore_saved(self) -> None:
        if not self.saved.exists():
            return
        saved = json.loads(self.saved.read_text())
        self._write(saved["key"], saved["doc"])
        self.saved.unlink()

    def forwarding(self, spawn: Spawner = popen_spawner, settle: Callable[[], None] | None = None) -> Any:
        return port_forwards(self.lab, OTEL_NAMESPACE, [(s, lp, rp) for s, lp, rp in OTEL_FORWARDS], spawn, settle)


# ---------------------------------------------------------------------------
# chaos-mesh: experiments on the lab's sample service, each with a time limit
# ---------------------------------------------------------------------------

CHAOS_NAMESPACE = "chaos-mesh"
CHAOS_REPO = "https://charts.chaos-mesh.org"
CHAOS_KINDS = ("podchaos", "networkchaos", "stresschaos", "iochaos", "dnschaos")
MANAGED_BY = {"app.kubernetes.io/managed-by": "sre-kit-practice"}
CHAOS_DURATION = "5m"


@dataclass(frozen=True)
class Experiment:
    key: str
    kind: str
    group: str
    what: str
    spec: dict[str, Any]
    #: why this experiment can't run in the lab (then it is listed, never faked)
    skip: str | None = None


def _sample(track_labels: dict[str, str] | None = None) -> dict[str, Any]:
    return {"namespaces": [NAMESPACE], "labelSelectors": track_labels or {"app.kubernetes.io/name": "sample"}}


CHAOS_EXPERIMENTS: tuple[Experiment, ...] = (
    Experiment("pod-failure", "PodChaos", "telemetry", "every sample pod is made unavailable (PodChaos pod-failure)",
               {"action": "pod-failure", "mode": "all", "selector": _sample()}),
    Experiment("network-delay", "NetworkChaos", "probes", "1s of network delay on every sample pod",
               {"action": "delay", "mode": "all", "selector": _sample(),
                "delay": {"latency": "1s", "jitter": "100ms", "correlation": "0"}}),
    Experiment("network-loss", "NetworkChaos", "probes", "80% packet loss on every sample pod",
               {"action": "loss", "mode": "all", "selector": _sample(), "loss": {"loss": "80", "correlation": "0"}}),
    Experiment("cpu-pressure", "StressChaos", "saturation", "CPU stress on every sample pod (2 workers at 100%)",
               {"mode": "all", "selector": _sample(), "stressors": {"cpu": {"workers": 2, "load": 100}}}),
    Experiment("memory-pressure", "StressChaos", "saturation",
               "memory stress past the sample pods' 128Mi limit (the OOM killer stops them)",
               {"mode": "all", "selector": _sample(), "stressors": {"memory": {"workers": 1, "size": "256MB"}}}),
    Experiment("dns-error", "DNSChaos", "traffic", "DNS lookups of the sample service fail for the load generator",
               {"action": "error", "mode": "all", "patterns": ["sample", "sample.*"],
                "selector": _sample({"app.kubernetes.io/name": "sample-load"})}),
    Experiment("disk-fault", "IOChaos", "saturation", "I/O errors on a sample pod volume",
               {"action": "fault", "mode": "all", "selector": _sample(), "volumePath": "/data", "errno": 5},
               skip="IOChaos acts on a mounted volume, and the lab's sample service has none and writes nothing to "
                    "disk, so no signal could notice; disk faults are practised on linux-vm (full disk, no inodes)"),
)


def experiment_manifest(exp: Experiment, name: str, duration: str = CHAOS_DURATION) -> dict[str, Any]:
    """A Chaos Mesh object with a random name (no fault type in it) and a time limit."""
    return {"apiVersion": "chaos-mesh.org/v1alpha1", "kind": exp.kind,
            "metadata": {"name": name, "namespace": NAMESPACE, "labels": dict(MANAGED_BY)},
            "spec": {**exp.spec, "duration": duration}}


@dataclass
class ChaosMeshDriver:
    lab: Lab
    target: str = "chaos-mesh"
    quiet: bool = False
    duration: str = CHAOS_DURATION
    _live: dict[str, tuple[str, str]] = field(default_factory=dict)

    def helm(self, *args: str, check: bool = True, quiet: bool = False) -> Any:
        return self.lab.run(["helm", *args, "--kubeconfig", str(self.lab.kubeconfig), "--kube-context", CONTEXT],
                            check=check, quiet=quiet or self.quiet)

    def up(self) -> None:
        self.lab.guard()
        self.helm("upgrade", "--install", "chaos-mesh", "chaos-mesh", "--repo", CHAOS_REPO, "--version", CHAOS_MESH,
                  "--namespace", CHAOS_NAMESPACE, "--create-namespace",
                  "--set", "chaosDaemon.runtime=containerd",
                  "--set", "chaosDaemon.socketPath=/run/containerd/containerd.sock",
                  "--set", "dnsServer.create=true", "--wait", "--timeout", "10m")

    def cleanup(self) -> None:
        """Delete every experiment the kit made (by label), even ones from an interrupted run."""
        self.lab.kubectl("delete", ",".join(CHAOS_KINDS), "-l", "app.kubernetes.io/managed-by=sre-kit-practice",
                         "--ignore-not-found", check=False, quiet=self.quiet)

    def down(self) -> None:
        self.lab.guard()
        self.cleanup()
        self.helm("uninstall", "chaos-mesh", "--namespace", CHAOS_NAMESPACE, "--wait", check=False)
        self.lab.kubectl("delete", "namespace", CHAOS_NAMESPACE, "--ignore-not-found", "--wait=false", namespaced=False)

    def installed(self) -> bool:
        r = self.helm("list", "--namespace", CHAOS_NAMESPACE, "-o", "json", check=False, quiet=True)
        try:
            return any(x.get("name") == "chaos-mesh" for x in json.loads(r.stdout or "[]"))
        except json.JSONDecodeError:
            return False

    def version(self) -> str:
        return f"Chaos Mesh {CHAOS_MESH} on {CONTEXT}"

    def faults(self) -> list[Fault]:
        return [Fault(e.key, e.what, LAB_SERVICE, e.group, e.what) for e in CHAOS_EXPERIMENTS if not e.skip]

    def guard(self) -> None:
        self.lab.guard()
        if not self.installed():
            raise LabRefused(f"Chaos Mesh is not installed in {CONTEXT} (run `sre-kit practice up chaos-mesh`)")
        self.cleanup()

    def inject(self, fault: Fault) -> None:
        exp = next(e for e in CHAOS_EXPERIMENTS if e.key == fault.key)
        name = f"sre-kit-{secrets.token_hex(4)}"
        self._live[fault.key] = (exp.kind.lower(), name)
        with _hushed(self.lab, self.quiet):
            self.lab.kubectl("apply", "-f", "-", stdin=yaml.safe_dump(experiment_manifest(exp, name, self.duration)))

    def undo(self, fault: Fault) -> None:
        kind, name = self._live.pop(fault.key, ("", ""))
        with _hushed(self.lab, self.quiet):
            if name:
                self.lab.kubectl("delete", kind, name, "--ignore-not-found", check=False)
            self.cleanup()
