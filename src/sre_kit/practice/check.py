"""``sre-kit practice check <target>``: read-only, and always first.

It reports memory, disk, access and software against what the target needs, says which
tools will work there, and the result decides whether ``up`` may start anything.

Read-only means: ``docker info``/``docker stats``, ``kind get clusters``, ``helm version``,
``kubectl kustomize`` (renders local files), ``ssh <host> true`` for a VM you name, and
``kubectl --context <ctx> get nodes|namespaces`` only for a context you name. The current
kubectl context is never read or used.
"""

from __future__ import annotations

import re
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from sre_kit.lab import (CLUSTER, DEFAULT_NAMESPACES, KILLERCODA_HOST_FILE, allowed_extra_namespaces, MAX_NODES, NAMESPACE, PROFILE_MEMORY_BYTES, Result, Runner,
                         manifest_memory_limits, parse_quantity, subprocess_runner)
from sre_kit.paths import pack_dir
from sre_kit.practice.targets import GIB, KIND_NODE_ALLOWANCE, TARGETS, Target

#: disk the kit asks for on the machine running kind (images and the node's volume): a kit estimate
KIND_DISK_BYTES = 10 * GIB


@dataclass
class Row:
    what: str
    need: str
    have: str
    #: True fits, False doesn't, None unknown (unknown never counts as fitting)
    ok: bool | None
    reason: str = ""
    #: informational rows don't decide whether the target fits
    required: bool = True


@dataclass
class CheckReport:
    target: str
    where: str
    version: str
    rows: list[Row] = field(default_factory=list)
    tools: tuple[int, ...] = ()
    profile: str | None = None
    notes: list[str] = field(default_factory=list)
    impractical: str | None = None

    @property
    def fits(self) -> bool:
        return self.impractical is None and all(r.ok is True for r in self.rows if r.required)

    @property
    def blockers(self) -> list[str]:
        if self.impractical:
            return [self.impractical]
        return [f"{r.what}: {r.reason or ('unknown' if r.ok is None else 'not enough')}"
                for r in self.rows if r.required and r.ok is not True]

    def as_dict(self) -> dict[str, Any]:
        return {"target": self.target, "where": self.where, "version": self.version, "fits": self.fits,
                "profile": self.profile, "tools": list(self.tools if self.fits else ()),
                "rows": [r.__dict__ for r in self.rows], "blockers": self.blockers, "notes": self.notes,
                "impractical": self.impractical}


@dataclass
class Probe:
    """Everything check reads, injected so tests use fakes."""

    state: Path
    runner: Runner = subprocess_runner
    which: Callable[[str], str | None] = shutil.which
    disk_free: Callable[[Path], int] = lambda p: shutil.disk_usage(_existing(p)).free
    exists: Callable[[str], bool] = lambda p: Path(p).exists()

    def run(self, *argv: str) -> Result:
        try:
            return self.runner(list(argv), None)
        except FileNotFoundError as e:
            return Result(127, "", str(e))


def _existing(p: Path) -> Path:
    while not p.exists() and p != p.parent:
        p = p.parent
    return p


def gib(n: int | float) -> str:
    return f"{n / GIB:.1f} GiB"


_SIZE = re.compile(r"^\s*([\d.]+)\s*([KMGT]?i?B|B)\s*$", re.I)
_UNITS = {"b": 1, "kb": 1000, "mb": 1000**2, "gb": 1000**3, "tb": 1000**4, "kib": 1024, "mib": 1024**2,
          "gib": 1024**3, "tib": 1024**4}


def parse_size(text: str) -> int | None:
    m = _SIZE.match(text or "")
    if not m:
        return None
    return int(float(m.group(1)) * _UNITS[m.group(2).lower()])


def docker_memory(probe: Probe) -> tuple[int | None, int | None, str]:
    """(Docker's total memory, memory used by running containers, reason)."""
    r = probe.run("docker", "info", "--format", "{{.MemTotal}}")
    if r.returncode != 0 or not r.stdout.strip().isdigit():
        return None, None, "Docker is not running or not installed: " + (r.stderr or r.stdout).strip()[:160]
    total = int(r.stdout.strip())
    s = probe.run("docker", "stats", "--no-stream", "--format", "{{.MemUsage}}")
    if s.returncode != 0:
        return total, None, "couldn't read container memory use: " + (s.stderr or s.stdout).strip()[:160]
    used = 0
    for line in s.stdout.splitlines():
        part = line.split("/", 1)[0].strip()
        if not part:
            continue
        v = parse_size(part)
        if v is None:
            return total, None, f"couldn't read container memory use from {line!r}"
        used += v
    return total, used, ""


def software_rows(probe: Probe, names: tuple[str, ...]) -> list[Row]:
    return [Row(f"{n} installed", "yes", "yes" if probe.which(n) else "no", bool(probe.which(n)),
                "" if probe.which(n) else f"install {n}") for n in names]


def lab_memory_limits(probe: Probe, overlay: str = "lab") -> tuple[int | None, str]:
    """The overlay's memory limits, from ``kubectl kustomize`` (a local render, no cluster)."""
    path = str(pack_dir() / "overlays" / overlay)
    # a local render only: kustomize itself when installed, so kubectl's config is never loaded
    r = probe.run("kustomize", "build", path) if probe.which("kustomize") else probe.run("kubectl", "kustomize", path)
    if r.returncode != 0:
        return None, "couldn't render the overlay: " + (r.stderr or r.stdout).strip()[:160]
    try:
        docs = [d for d in yaml.safe_load_all(r.stdout) if d]
    except yaml.YAMLError as e:
        return None, f"couldn't parse the rendered overlay: {e}"
    limits = manifest_memory_limits(docs)
    return sum(limits.values()), f"{len(limits)} containers"


def kind_clusters(probe: Probe) -> tuple[list[str] | None, str]:
    r = probe.run("kind", "get", "clusters")
    if r.returncode != 0:
        return None, (r.stderr or r.stdout).strip()[:160] or "kind failed"
    return [c for c in r.stdout.split() if c], ""


def helm_version(probe: Probe) -> tuple[tuple[int, int] | None, str]:
    r = probe.run("helm", "version", "--short")
    m = re.search(r"v(\d+)\.(\d+)", r.stdout or "")
    if r.returncode != 0 or not m:
        return None, (r.stderr or r.stdout).strip()[:120] or "helm not found"
    return (int(m.group(1)), int(m.group(2))), r.stdout.strip()


def memory_row(probe: Probe, need: int, label: str) -> Row:
    total, used, why = docker_memory(probe)
    if total is None or used is None:
        return Row("Docker memory free", gib(need), "unknown", None, why)
    free = total - used
    return Row("Docker memory free", f"{gib(need)} ({label})", f"{gib(free)} of {gib(total)}", free >= need,
               "" if free >= need else f"Docker has {gib(free)} free; raise Docker's memory limit or stop containers")


def check(name: str, probe: Probe, *, profile: str | None = None, context: str | None = None,
          host: str | None = None, aiopslab_dir: Path | None = None) -> CheckReport:
    t = TARGETS.get(name)
    if t is None:
        raise KeyError(f"unknown target {name!r}; one of {', '.join(TARGETS)}")
    rep = CheckReport(t.name, t.where, t.version, notes=[t.notes] if t.notes else [])
    if t.impractical:
        rep.impractical = t.impractical
        if t.memory:
            rep.rows.append(memory_row(probe, t.memory, t.memory_source))
        return rep
    {"kind": _kind, "kind-own": _kind_own, "disposable": _disposable, "ssh": _ssh, "paste": _paste}[t.access](
        t, rep, probe, profile=profile, context=context, host=host, aiopslab_dir=aiopslab_dir)
    rep.tools = t.tools if rep.fits else ()
    return rep


def _disk_row(probe: Probe, need: int) -> Row:
    free = probe.disk_free(probe.state)
    return Row("Disk free (state folder)", f"{gib(need)} (kit estimate for images)", gib(free), free >= need,
               "" if free >= need else "free some disk space")


def _kind(t: Target, rep: CheckReport, probe: Probe, *, profile: str | None, **_: Any) -> None:
    rep.rows += software_rows(probe, t.software)
    clusters, why = kind_clusters(probe) if probe.which("kind") else (None, "kind is not installed")
    lab_up = clusters is not None and CLUSTER in clusters
    if t.name == "lab":
        limits, lwhy = lab_memory_limits(probe)
        if limits is None:
            rep.rows.append(Row("Docker memory free", "the lab overlay's limits", "unknown", None, lwhy))
        elif lab_up:
            rep.rows.append(Row("Docker memory free", "already running", "the lab is up", True,
                                f"kind cluster {CLUSTER} exists"))
        else:
            rep.rows.append(memory_row(probe, limits + KIND_NODE_ALLOWANCE,
                                       f"{gib(limits)} of limits + {gib(KIND_NODE_ALLOWANCE)} for the kind node"))
        rep.rows.append(_disk_row(probe, KIND_DISK_BYTES))
        return
    rep.rows.append(Row(f"kind cluster {CLUSTER}", "up (sre-kit lab up)",
                        "unknown" if clusters is None else ("up" if lab_up else "not found"),
                        None if clusters is None else lab_up, why or ("" if lab_up else "run `sre-kit lab up` first")))
    if "helm" in t.software:
        v, hwhy = helm_version(probe)
        need = (3, 14) if t.name == "otel-demo" else (3, 0)
        rep.rows.append(Row("Helm version", f"{need[0]}.{need[1]}+", hwhy if v is None else f"{v[0]}.{v[1]}",
                            None if v is None else v >= need, "" if v and v >= need else f"install Helm {need[0]}.{need[1]}+"))
    if t.memory is not None:
        need, label = t.memory, t.memory_source
        if t.small and profile == t.small[0]:
            need, label = t.small[1], t.small[2]
            rep.profile = t.small[0]
        row = memory_row(probe, need, label)
        rep.rows.append(row)
        if t.small and profile != t.small[0] and row.ok is False:
            rep.notes.append(f"A smaller profile exists: --profile {t.small[0]} ({gib(t.small[1])}: {t.small[2]}).")
    else:
        rep.rows.append(Row("Memory", "not stated", "-", None, t.memory_source, required=False))
    rep.rows.append(_disk_row(probe, KIND_DISK_BYTES))


def _kind_own(t: Target, rep: CheckReport, probe: Probe, *, aiopslab_dir: Path | None, **_: Any) -> None:
    from sre_kit.practice.targets import AIOPSLAB_COMMIT

    rep.rows += software_rows(probe, t.software)
    total, used, why = docker_memory(probe)
    rep.rows.append(Row("Docker memory free", "not stated", "unknown" if total is None or used is None
                        else f"{gib(total - used)} of {gib(total)}", None, t.memory_source + (f"; {why}" if why else ""),
                        required=False))
    rep.rows.append(_disk_row(probe, KIND_DISK_BYTES))
    if aiopslab_dir is None:
        rep.rows.append(Row("AIOpsLab checkout", f"commit {AIOPSLAB_COMMIT}", "not given", None,
                            "pass --aiopslab-dir <your clone of microsoft/AIOpsLab>"))
        return
    r = probe.run("git", "-C", str(aiopslab_dir), "rev-parse", "HEAD")
    head = r.stdout.strip()
    ok = r.returncode == 0 and head.startswith(AIOPSLAB_COMMIT)
    rep.rows.append(Row("AIOpsLab checkout", f"commit {AIOPSLAB_COMMIT}", head[:12] or "not a git checkout", ok,
                        "" if ok else f"check out {AIOPSLAB_COMMIT} (the version this connector was written for)"))
    kc = Path(aiopslab_dir) / "kind" / "kind-config-arm.yaml"
    rep.rows.append(Row("AIOpsLab kind config", "kind/kind-config-arm.yaml (or -x86)",
                        "found" if probe.exists(str(kc)) or probe.exists(str(kc).replace("-arm", "-x86")) else "missing",
                        probe.exists(str(kc)) or probe.exists(str(kc).replace("-arm", "-x86"))))


def _disposable(t: Target, rep: CheckReport, probe: Probe, *, context: str | None, **_: Any) -> None:
    rep.rows += software_rows(probe, t.software)
    rep.profile = "killercoda"
    if not context:
        inside = probe.exists(KILLERCODA_HOST_FILE)
        rep.rows.append(Row("Cluster", f"{MAX_NODES} nodes at most, default namespaces only", "not checked", None,
                            ("inside Killercoda: " if inside else "")
                            + "run this inside the browser terminal with --context <its context> "
                              "(the current context is never used)"))
        if t.name == "kodekloud":
            rep.notes.append("Without a cluster that passes, only tool 2 works there, by the pasted host check "
                             "(sre-kit host-check --print-script).")
        return
    base = ["kubectl", "--context", context]
    r = probe.run(*base, "get", "nodes", "-o", "name")
    nodes = r.stdout.split() if r.returncode == 0 else None
    rep.rows.append(Row("Nodes", f"1-{MAX_NODES}", "unknown" if nodes is None else str(len(nodes)),
                        None if nodes is None else 0 < len(nodes) <= MAX_NODES,
                        (r.stderr or "").strip()[:160] if nodes is None else
                        ("" if 0 < len(nodes) <= MAX_NODES else f"{len(nodes)} nodes: the small lab refuses more than {MAX_NODES}")))
    r = probe.run(*base, "get", "namespaces", "-o", "jsonpath={.items[*].metadata.name}")
    names = r.stdout.split() if r.returncode == 0 else None
    allowed = allowed_extra_namespaces(t.name, inside_killercoda=probe.exists(KILLERCODA_HOST_FILE))
    extra = sorted(set(names or []) - DEFAULT_NAMESPACES - allowed - {NAMESPACE})
    rep.rows.append(Row("Namespaces", "defaults and sre-kit-lab only", "unknown" if names is None else
                        (", ".join(extra) + " extra" if extra else "defaults only"),
                        None if names is None else not extra,
                        "" if names is not None and not extra else
                        ("couldn't list namespaces" if names is None else "the small lab stops on a cluster with other namespaces")))
    r = probe.run(*base, "get", "nodes", "-o", "jsonpath={.items[*].status.allocatable.memory}")
    try:
        alloc = sum(parse_quantity(q) for q in r.stdout.split()) if r.returncode == 0 and r.stdout.split() else None
    except ValueError:
        alloc = None
    rep.rows.append(Row("Node memory allocatable", f"{gib(PROFILE_MEMORY_BYTES)} (the small lab's cap)",
                        "unknown" if alloc is None else gib(alloc), None if alloc is None else alloc >= PROFILE_MEMORY_BYTES,
                        "" if alloc and alloc >= PROFILE_MEMORY_BYTES else
                        ("couldn't read the nodes' allocatable memory" if alloc is None
                         else "not enough memory for the small lab")))
    if t.name == "kodekloud" and not rep.fits:
        rep.notes.append("The small lab won't run here; tool 2 still works by the pasted host check.")


def _ssh(t: Target, rep: CheckReport, probe: Probe, *, host: str | None, **_: Any) -> None:
    rep.rows += software_rows(probe, t.software)
    if not host:
        rep.rows.append(Row("SSH access", "a host you name", "not given", None, "pass --host <ssh host or alias>"))
        return
    r = probe.run("ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "--", host, "true")
    rep.rows.append(Row("SSH access", f"key login to {host}", "works" if r.returncode == 0 else "failed",
                        r.returncode == 0, "" if r.returncode == 0 else (r.stderr or "").strip()[:160]))


def _paste(t: Target, rep: CheckReport, probe: Probe, **_: Any) -> None:
    rep.rows.append(Row("Access", "a terminal you can paste into", "browser terminal", True,
                        "nothing is installed there; paste `sre-kit host-check --print-script`"))
