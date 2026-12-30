"""Read-only facts about the targets of a mitigation: Deployments, their revisions, Argo
Rollouts and Argo CD applications.

Mitigation's safety checks and preview read these. Nothing here changes anything:

* :class:`KubectlReader` runs only ``kubectl get ... -o json`` and, for the two forms that
  support it, the server-side dry run of an already validated command
  (``--dry-run=server``, which the API server evaluates and discards). It always passes
  the configured ``execution.kube_context`` and refuses to run without one, so it can never
  read whatever context happens to be current.
* :class:`ArgoReader` sends ``GET /api/v1/applications/<name>`` only.
* :class:`DemoFacts` reads ``fixtures/demo_cluster.json``.

A failure to read is a :class:`FactsError` (the check becomes Unknown with the reason); a
target that does not exist is ``None``.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

import httpx

from sre_kit.models import utcnow

Runner = Callable[[list[str]], subprocess.CompletedProcess[str]]
LABEL = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._/-]{0,250}[A-Za-z0-9])?$")
NAME = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
REVISION_ANNOTATION = "deployment.kubernetes.io/revision"
ARGO_TRACKING = "argocd.argoproj.io/tracking-id"


class FactsError(RuntimeError):
    """The facts could not be read (no context, timeout, permission, bad output)."""


@dataclass(frozen=True)
class DeploymentFacts:
    name: str
    namespace: str
    replicas: int
    ready: int
    updated: int
    available: int
    generation: int
    observed_generation: int
    revision: int | None
    image: str | None
    resource_version: str
    #: the Argo CD application that manages it (tracking annotation / instance label), if any
    managed_by_app: str | None = None
    selector: dict[str, str] = field(default_factory=dict)

    @property
    def rolling(self) -> bool:
        """A rollout is still in progress."""
        return (self.observed_generation < self.generation or self.updated < self.replicas
                or self.available < self.updated)


@dataclass(frozen=True)
class RevisionFacts:
    revision: int
    image: str | None
    replicaset: str


@dataclass(frozen=True)
class AppHistory:
    id: int
    revision: str
    deployed_at: datetime | None = None


@dataclass(frozen=True)
class AppFacts:
    name: str
    auto_sync: bool
    self_heal: bool
    history: tuple[AppHistory, ...]
    current_revision: str | None
    operation_phase: str | None
    sync_status: str
    health_status: str
    repo_url: str | None = None

    def entry(self, history_id: int) -> AppHistory | None:
        return next((h for h in self.history if h.id == history_id), None)

    @property
    def current_id(self) -> int | None:
        return self.history[-1].id if self.history else None


@dataclass(frozen=True)
class RolloutFacts:
    name: str
    namespace: str
    phase: str
    stable_image: str | None
    canary_image: str | None
    resource_version: str


class ClusterFacts(Protocol):
    """Where the facts come from (``label`` is shown on the page: "demo data" or the context)."""

    label: str

    def deployment(self, namespace: str, name: str) -> DeploymentFacts | None: ...
    def revisions(self, namespace: str, name: str) -> list[RevisionFacts]: ...
    def rollout(self, namespace: str, name: str) -> RolloutFacts | None: ...
    def app(self, name: str) -> AppFacts | None: ...
    def dry_run(self, argv: list[str]) -> tuple[int, str]: ...


# --- parsing (shared by the live readers and the demo fixture) ------------------------------

def _int(v: Any, default: int = 0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def parse_deployment(obj: dict[str, Any]) -> DeploymentFacts:
    md, spec, st = obj.get("metadata", {}), obj.get("spec", {}), obj.get("status", {})
    ann, labels = md.get("annotations") or {}, md.get("labels") or {}
    containers = (spec.get("template", {}).get("spec", {}) or {}).get("containers") or [{}]
    tracking = ann.get(ARGO_TRACKING)
    app = tracking.split(":", 1)[0] if tracking else labels.get("app.kubernetes.io/instance")
    rev = ann.get(REVISION_ANNOTATION)
    return DeploymentFacts(
        name=str(md.get("name", "")), namespace=str(md.get("namespace", "")),
        replicas=_int(spec.get("replicas"), 1), ready=_int(st.get("readyReplicas")),
        updated=_int(st.get("updatedReplicas")), available=_int(st.get("availableReplicas")),
        generation=_int(md.get("generation")), observed_generation=_int(st.get("observedGeneration")),
        revision=_int(rev) if rev is not None else None, image=containers[0].get("image"),
        resource_version=str(md.get("resourceVersion", "")), managed_by_app=app,
        selector={str(k): str(v) for k, v in ((spec.get("selector") or {}).get("matchLabels") or {}).items()})


def parse_revisions(obj: dict[str, Any], deployment: str) -> list[RevisionFacts]:
    out = []
    for rs in obj.get("items", []):
        md = rs.get("metadata", {})
        owners = [o.get("name") for o in md.get("ownerReferences") or [] if o.get("kind") == "Deployment"]
        if deployment not in owners:
            continue
        rev = (md.get("annotations") or {}).get(REVISION_ANNOTATION)
        if rev is None:
            continue
        containers = ((rs.get("spec", {}).get("template", {}).get("spec", {}) or {}).get("containers")) or [{}]
        out.append(RevisionFacts(_int(rev), containers[0].get("image"), str(md.get("name", ""))))
    return sorted(out, key=lambda r: r.revision)


def parse_rollout(obj: dict[str, Any]) -> RolloutFacts:
    md, st = obj.get("metadata", {}), obj.get("status", {})
    return RolloutFacts(name=str(md.get("name", "")), namespace=str(md.get("namespace", "")),
                        phase=str(st.get("phase", "Unknown")), stable_image=st.get("stableImage"),
                        canary_image=st.get("canaryImage"), resource_version=str(md.get("resourceVersion", "")))


def _ts(v: Any) -> datetime | None:
    if not v:
        return None
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None


def parse_app(obj: dict[str, Any]) -> AppFacts:
    md, spec, st = obj.get("metadata", {}), obj.get("spec", {}), obj.get("status", {})
    automated = (spec.get("syncPolicy") or {}).get("automated")
    history = tuple(sorted((AppHistory(_int(h.get("id")), str(h.get("revision", "")), _ts(h.get("deployedAt")))
                            for h in st.get("history") or []), key=lambda h: h.id))
    return AppFacts(
        name=str(md.get("name", "")), auto_sync=automated is not None,
        self_heal=bool((automated or {}).get("selfHeal")), history=history,
        current_revision=(st.get("sync") or {}).get("revision"),
        operation_phase=(st.get("operationState") or {}).get("phase"),
        sync_status=str((st.get("sync") or {}).get("status", "Unknown")),
        health_status=str((st.get("health") or {}).get("status", "Unknown")),
        repo_url=(spec.get("source") or {}).get("repoURL"))


# --- live readers ---------------------------------------------------------------------------

def _check_names(*names: str) -> None:
    for n in names:
        if not NAME.match(n):
            raise FactsError(f"refusing to read an invalid name {n!r}")


class KubectlReader:
    """``kubectl get`` on the configured context, and nothing else (plus server dry runs)."""

    def __init__(self, context: str | None, *, runner: Runner | None = None, timeout: int = 15) -> None:
        self.context = context
        self.timeout = timeout
        self.runner = runner or self._run
        self.label = f"context {context}" if context else "no context"

    def _run(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout + 5, check=False)  # noqa: S603

    def _argv(self, args: list[str]) -> list[str]:
        if not self.context:
            raise FactsError("execution.kube_context is not set, so the kit won't read the cluster "
                             "(it never uses whatever context is current)")
        return ["kubectl", *args, f"--context={self.context}", f"--request-timeout={self.timeout}s"]

    def _get(self, args: list[str]) -> dict[str, Any] | None:
        argv = self._argv(["get", *args, "-o", "json"])
        try:
            proc = self.runner(argv)
        except (OSError, subprocess.SubprocessError) as exc:
            raise FactsError(f"kubectl failed: {exc}") from exc
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            if "NotFound" in err or "not found" in err:
                return None
            raise FactsError(f"kubectl get failed (exit {proc.returncode}): {err[:300]}")
        try:
            return json.loads(proc.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise FactsError(f"kubectl returned invalid JSON: {exc}") from exc

    def deployment(self, namespace: str, name: str) -> DeploymentFacts | None:
        _check_names(namespace, name)
        obj = self._get([f"deployment/{name}", "-n", namespace])
        return parse_deployment(obj) if obj else None

    def revisions(self, namespace: str, name: str) -> list[RevisionFacts]:
        dep = self.deployment(namespace, name)
        if dep is None:
            return []
        pairs = [f"{k}={v}" for k, v in dep.selector.items() if LABEL.match(k) and LABEL.match(v)]
        if not pairs:
            raise FactsError(f"deployment {namespace}/{name} has no usable label selector")
        obj = self._get(["replicasets", "-n", namespace, "-l", ",".join(pairs)])
        return parse_revisions(obj or {}, name)

    def rollout(self, namespace: str, name: str) -> RolloutFacts | None:
        _check_names(namespace, name)
        obj = self._get([f"rollouts.argoproj.io/{name}", "-n", namespace])
        return parse_rollout(obj) if obj else None

    def app(self, name: str) -> AppFacts | None:  # noqa: ARG002 - Argo CD apps come from ArgoReader
        raise FactsError("Argo CD is not configured (set argocd.url and the token environment variable)")

    def dry_run(self, argv: list[str]) -> tuple[int, str]:
        """Run a validated kubectl command with ``--dry-run=server`` (evaluated and discarded)."""
        if not argv or argv[0] != "kubectl" or not (argv[1:3] == ["rollout", "undo"] or argv[1:2] == ["scale"]):
            raise FactsError("only kubectl rollout undo and kubectl scale support a dry run here")
        full = self._argv([*argv[1:], "--dry-run=server"])
        try:
            proc = self.runner(full)
        except (OSError, subprocess.SubprocessError) as exc:
            raise FactsError(f"kubectl failed: {exc}") from exc
        return proc.returncode, ((proc.stdout or "") + (proc.stderr or ""))[-4000:]


class ArgoReader:
    """``GET /api/v1/applications/<name>`` only."""

    def __init__(self, base_url: str, *, token: str | None, timeout: float = 10.0,
                 client: httpx.Client | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self.client = client or httpx.Client(timeout=timeout, headers=headers)

    def app(self, name: str) -> AppFacts | None:
        _check_names(name)
        try:
            resp = self.client.get(f"{self.base_url}/api/v1/applications/{name}")
        except httpx.HTTPError as exc:
            raise FactsError(f"Argo CD unreachable: {type(exc).__name__}") from exc
        if resp.status_code == 404:
            return None
        if resp.status_code in (401, 403):
            raise FactsError(f"Argo CD refused the token (HTTP {resp.status_code})")
        if resp.status_code >= 400:
            raise FactsError(f"Argo CD returned HTTP {resp.status_code}")
        try:
            return parse_app(resp.json())
        except ValueError as exc:
            raise FactsError(f"Argo CD returned invalid JSON: {exc}") from exc


class LiveFacts:
    """kubectl for workloads, Argo CD's API for applications."""

    def __init__(self, kubectl: KubectlReader, argo: ArgoReader | None) -> None:
        self.kubectl, self.argo = kubectl, argo
        self.label = kubectl.label

    def deployment(self, namespace: str, name: str) -> DeploymentFacts | None:
        return self.kubectl.deployment(namespace, name)

    def revisions(self, namespace: str, name: str) -> list[RevisionFacts]:
        return self.kubectl.revisions(namespace, name)

    def rollout(self, namespace: str, name: str) -> RolloutFacts | None:
        return self.kubectl.rollout(namespace, name)

    def app(self, name: str) -> AppFacts | None:
        if self.argo is None:
            return self.kubectl.app(name)
        return self.argo.app(name)

    def dry_run(self, argv: list[str]) -> tuple[int, str]:
        return self.kubectl.dry_run(argv)


# --- demo -----------------------------------------------------------------------------------

class DemoFacts:
    """The demo cluster, from a fixture. Dry runs are simulated and say so."""

    label = "demo data"

    def __init__(self, path: Path) -> None:
        data = json.loads(Path(path).read_text())
        self.deployments = {f"{d['metadata']['namespace']}/{d['metadata']['name']}": d for d in data["deployments"]}
        self.replicasets = data.get("replicasets", [])
        self.rollouts = {f"{r['metadata']['namespace']}/{r['metadata']['name']}": r for r in data.get("rollouts", [])}
        self.apps = {a["metadata"]["name"]: a for a in data.get("applications", [])}

    def deployment(self, namespace: str, name: str) -> DeploymentFacts | None:
        obj = self.deployments.get(f"{namespace}/{name}")
        return parse_deployment(obj) if obj else None

    def revisions(self, namespace: str, name: str) -> list[RevisionFacts]:
        items = [rs for rs in self.replicasets if rs["metadata"].get("namespace") == namespace]
        return parse_revisions({"items": items}, name)

    def rollout(self, namespace: str, name: str) -> RolloutFacts | None:
        obj = self.rollouts.get(f"{namespace}/{name}")
        return parse_rollout(obj) if obj else None

    def app(self, name: str) -> AppFacts | None:
        obj = self.apps.get(name)
        return parse_app(obj) if obj else None

    def dry_run(self, argv: list[str]) -> tuple[int, str]:
        return 0, f"(demo, simulated at {utcnow():%H:%M:%S}Z) server dry run accepted: {' '.join(argv)}"
