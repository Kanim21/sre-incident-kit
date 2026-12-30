"""Stage 5 - Prevent: pre-merge / CI guardrail checker (built-in checks).

Scans files for:

* **Workload basics** (Deployment, StatefulSet, DaemonSet, Job, CronJob, Pod, ReplicaSet,
  Argo Rollout): missing CPU/memory requests or limits, limits below requests, ``:latest``
  or untagged images, missing readiness probes, liveness and startup probe mistakes, and
  ``*timeout*: 0`` values anywhere in YAML.
* **Resilience**: a single replica, no PodDisruptionBudget, no spread across nodes, unsafe
  rollout settings.
* **Security**: privileged containers, host network/PID/IPC/ports/paths, running as root,
  privilege escalation, dangerous capabilities, plain-text secrets, broad RBAC.
* **Terraform** (``*.tf``, parsed as HCL by :mod:`sre_kit.hcl`): open network rules,
  deletion protection off, no final snapshot, unencrypted storage, zero timeouts.
* **Alerts and SLOs** (rule files, PrometheusRule CRDs, rules embedded in ConfigMaps):
  invalid PromQL, queries for jobs that are never scraped, missing runbooks or service
  labels, runbook and ``adr`` links to files that do not exist.

Files that a ``kustomization.yaml`` lists as patches hold partial objects, so checks for
something *missing* skip them; checks for something *set to a bad value* still apply.
Helm chart ``templates/`` hold Go templates, not YAML, and are only checked once rendered
(see :mod:`sre_kit.prevention`).

Every finding has a stable rule id (see :data:`RULES`), file, line, reason and suggested
fix. Nothing here writes to the scanned files. Exit status is non-zero when any finding
meets ``fail_on`` severity, so it can gate a CI job directly.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any

import yaml

from sre_kit import hcl

WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod", "ReplicaSet", "Rollout"}
SERVING_KINDS = {"Deployment", "StatefulSet", "Rollout"}  # readiness probe is critical for these
_ZERO = {0, "0", "0s", "0ms", 0.0}
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 5000
SKIP_DIRS = {".git", "node_modules", ".terraform", "__pycache__", ".venv", "venv"}


class Level(IntEnum):
    """Finding severity (ordered)."""

    INFO = 0
    WARNING = 1
    CRITICAL = 2


@dataclass(frozen=True)
class Rule:
    id: str
    category: str  # workload | resilience | security | terraform | alerts
    title: str
    fix: str


_RULES = [
    # workload basics
    Rule("missing-request", "workload", "No CPU or memory request",
         "Set resources.requests.cpu and .memory from observed usage (p95 plus headroom)."),
    Rule("missing-limit", "workload", "No memory or CPU limit",
         "Set resources.limits.memory; set a CPU limit or document why you leave it unset."),
    Rule("limit-below-request", "workload", "Limit below request",
         "Raise the limit to at least the request; the API server rejects limit < request."),
    Rule("mutable-image-tag", "workload", "Mutable or missing image tag",
         "Pin the image to a version tag or, better, a digest (image@sha256:...)."),
    Rule("missing-readiness-probe", "workload", "No readiness probe",
         "Add a readinessProbe that checks the container can serve traffic."),
    Rule("liveness-same-as-readiness", "workload", "Liveness probe identical to readiness",
         "Make liveness check only the process itself (a cheap /healthz) with a higher failureThreshold "
         "than readiness, so a slow dependency stops traffic without restarting pods."),
    Rule("liveness-kills-slow-start", "workload", "Liveness probe can kill a slow start",
         "Add a startupProbe, or raise initialDelaySeconds so failureThreshold x periodSeconds covers startup."),
    Rule("startup-probe-without-liveness", "workload", "Startup probe with no liveness probe",
         "A startupProbe only gates the liveness probe; add a livenessProbe or remove the startupProbe."),
    Rule("probe-timeout-over-period", "workload", "Probe timeout longer than its period",
         "Make timeoutSeconds shorter than periodSeconds."),
    Rule("probe-unknown-port", "workload", "Probe uses a port name the container doesn't declare",
         "Use a port number or a name listed under the container's ports."),
    Rule("zero-timeout", "workload", "Timeout set to zero",
         "Set a real timeout; zero usually means 'wait forever' or is rejected."),
    Rule("yaml-parse-error", "workload", "File doesn't parse",
         "Fix the syntax; nothing in this file was checked."),
    # resilience
    Rule("single-replica", "resilience", "Single replica",
         "Run at least 2 replicas (or an HPA with minReplicas >= 2) so a node drain or crash isn't an outage."),
    Rule("no-pdb", "resilience", "No PodDisruptionBudget",
         "Add a PodDisruptionBudget (e.g. maxUnavailable: 1) selecting these pods."),
    Rule("no-spread", "resilience", "Replicas not spread across nodes",
         "Add topologySpreadConstraints on kubernetes.io/hostname (or a preferred podAntiAffinity)."),
    Rule("unsafe-rollout", "resilience", "Unsafe rollout settings",
         "Use RollingUpdate with maxUnavailable below the replica count and maxSurge above zero."),
    # security
    Rule("privileged-container", "security", "Privileged container",
         "Remove securityContext.privileged; grant only the capabilities the container needs."),
    Rule("host-namespace", "security", "Host network, PID or IPC",
         "Remove hostNetwork/hostPID/hostIPC; use a Service or a sidecar instead."),
    Rule("host-path", "security", "hostPath volume",
         "Use a PersistentVolumeClaim, emptyDir or a CSI volume; if a node agent needs it, mount it read-only."),
    Rule("host-port", "security", "hostPort",
         "Expose the port with a Service instead of binding the node's port."),
    Rule("run-as-root", "security", "May run as root",
         "Set securityContext.runAsNonRoot: true and a non-zero runAsUser."),
    Rule("privilege-escalation", "security", "Privilege escalation allowed",
         "Set securityContext.allowPrivilegeEscalation: false."),
    Rule("dangerous-capability", "security", "Dangerous Linux capability",
         "Drop ALL capabilities and add back only what's needed (never SYS_ADMIN or ALL)."),
    Rule("plaintext-secret", "security", "Plain-text secret",
         "Move the value to a Secret managed outside Git (External Secrets, Sealed Secrets, SOPS) and "
         "reference it with valueFrom.secretKeyRef; rotate the exposed value."),
    Rule("broad-rbac", "security", "Broad RBAC",
         "Grant specific verbs on specific resources; avoid '*' and cluster-admin bindings."),
    # terraform
    Rule("open-network-rule", "terraform", "Open to the whole internet",
         "Restrict the source to known ranges (a VPN, a load balancer's security group, office CIDRs)."),
    Rule("deletion-protection-off", "terraform", "Deletion protection off",
         "Turn deletion protection on (deletion_protection = true) for stateful resources."),
    Rule("no-final-snapshot", "terraform", "No final snapshot",
         "Set skip_final_snapshot = false and a final_snapshot_identifier."),
    Rule("unencrypted-storage", "terraform", "Unencrypted storage",
         "Turn on encryption at rest (storage_encrypted / encrypted = true, with a KMS key)."),
    Rule("hcl-parse-error", "terraform", "Terraform file doesn't parse",
         "Fix the syntax (terraform fmt shows where); nothing in this file was checked."),
    # alerts and SLOs
    Rule("invalid-promql", "alerts", "Invalid PromQL",
         "Fix the expression; check it with promtool check rules or the Prometheus query page."),
    Rule("unscraped-job", "alerts", "Query for a job that is never scraped",
         "Fix the job name, or add the scrape job; an alert on a missing series never fires."),
    Rule("invalid-rule", "alerts", "Rule promtool rejects",
         "Fix what promtool reports (often a broken template in an annotation); run promtool check rules."),
    Rule("missing-runbook", "alerts", "No runbook",
         "Add a runbook_url annotation that points at the steps for this alert."),
    Rule("missing-runbook-file", "alerts", "Runbook link to a missing file",
         "Fix the path, or add the runbook file."),
    Rule("missing-service-label", "alerts", "No service label",
         "Add labels.service (or keep the service label in the expression) so the alert routes to an owner."),
    Rule("unlinked-adr", "alerts", "ADR link to a missing file",
         "Fix the adr annotation's path, or add the ADR."),
]
RULES: dict[str, Rule] = {r.id: r for r in _RULES}
CATEGORIES = {"workload": "Workload basics", "resilience": "Resilience", "security": "Security",
              "terraform": "Terraform", "alerts": "Alerts and SLOs"}


@dataclass(frozen=True)
class Finding:
    """One guardrail violation. ``message`` is the reason; ``fix`` the suggested change."""

    file: str
    line: int
    level: Level
    rule: str
    resource: str
    message: str
    fix: str = ""
    category: str = ""
    sources: tuple[str, ...] = ("built-in",)

    def __post_init__(self) -> None:
        r = RULES.get(self.rule)
        if not self.fix:
            object.__setattr__(self, "fix", r.fix if r else "")
        if not self.category:
            object.__setattr__(self, "category", r.category if r else "workload")

    @property
    def fingerprint(self) -> str:
        """Stable id across scans: rule, file, resource and reason (not the line)."""
        digest = hashlib.sha1(self.message.encode()).hexdigest()[:10]
        return f"{self.rule}:{self.file}:{self.resource}:{digest}"

    def as_dict(self) -> dict[str, Any]:
        return {"file": self.file, "line": self.line, "level": self.level.name.lower(), "rule": self.rule,
                "resource": self.resource, "message": self.message, "fix": self.fix, "category": self.category,
                "sources": list(self.sources), "fingerprint": self.fingerprint}

    def github(self) -> str:
        """Render as a GitHub Actions workflow command (annotation)."""
        cmd = {Level.CRITICAL: "error", Level.WARNING: "warning", Level.INFO: "notice"}[self.level]
        text = f"{self.resource}: {self.message}" + (f" Fix: {self.fix}" if self.fix else "")
        text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        return f"::{cmd} file={self.file},line={self.line},title={self.rule}::{text}"


@dataclass
class ScanOptions:
    """Settings for checks that need more than one file."""

    service_label: str = "service"
    #: a runbook_url starting with this maps to a file in the scanned repo (rest of the URL = path)
    runbook_base_url: str | None = None
    #: scrape jobs that exist outside the scanned files
    extra_jobs: tuple[str, ...] = ()


@dataclass
class Report:
    """What a scan found, what it couldn't check, and what it looked at."""

    findings: list[Finding] = field(default_factory=list)
    #: {"category", "what", "reason"}: something that wasn't checked; never a pass
    unknowns: list[dict[str, str]] = field(default_factory=list)
    inventory: dict[str, int] = field(default_factory=dict)
    #: findings an ``ignore-check.sre-kit/<rule>`` annotation excepts: {"finding", "reason"}
    ignored: list[dict[str, Any]] = field(default_factory=list)
    #: every alerting and recording rule seen (for promtool)
    rules: list[RuleRef] = field(default_factory=list)

    def count(self, key: str, n: int = 1) -> None:
        self.inventory[key] = self.inventory.get(key, 0) + n

    def unknown(self, category: str, what: str, reason: str) -> None:
        self.unknowns.append({"category": category, "what": what, "reason": reason})


# --- YAML helpers ----------------------------------------------------------------------------

def _line(node: yaml.Node | None, path: tuple[Any, ...], default: int) -> int:
    """Line of the deepest key of ``path`` found under ``node`` (1-based)."""
    cur, line = node, default
    for p in path:
        if isinstance(cur, yaml.MappingNode):
            for k, v in cur.value:
                if getattr(k, "value", None) == p:
                    line, cur = k.start_mark.line + 1, v
                    break
            else:
                return line
        elif isinstance(cur, yaml.SequenceNode) and isinstance(p, int) and p < len(cur.value):
            cur = cur.value[p]
            line = cur.start_mark.line + 1
        else:
            return line
    return line


@dataclass
class Obj:
    """One YAML document of a scanned file."""

    file: str
    line: int
    doc: dict[str, Any]
    node: yaml.Node | None
    is_patch: bool = False
    where: str = ""

    @property
    def kind(self) -> str:
        return str(self.doc.get("kind", ""))

    @property
    def name(self) -> str:
        return str((self.doc.get("metadata") or {}).get("name", "?"))

    @property
    def namespace(self) -> str:
        return str((self.doc.get("metadata") or {}).get("namespace") or "")

    @property
    def resource(self) -> str:
        return f"{self.kind or 'doc'}/{self.name}{self.where}"

    def at(self, *path: Any) -> int:
        return _line(self.node, path, self.line)


def _pod_path(kind: str) -> tuple[str, ...]:
    if kind == "Pod":
        return ("spec",)
    if kind == "CronJob":
        return ("spec", "jobTemplate", "spec", "template", "spec")
    return ("spec", "template", "spec")


def _pod_spec(doc: dict[str, Any]) -> dict[str, Any] | None:
    cur: Any = doc
    for p in _pod_path(str(doc.get("kind", ""))):
        cur = cur.get(p) if isinstance(cur, dict) else None
    return cur if isinstance(cur, dict) else None


def _containers(spec: dict[str, Any]) -> Iterator[tuple[str, int, dict[str, Any]]]:
    for group in ("containers", "initContainers", "ephemeralContainers"):
        for i, c in enumerate(spec.get(group) or []):
            if isinstance(c, dict):
                yield group, i, c


def _image_tag_problem(image: str) -> str | None:
    if "@sha256:" in image:
        return None
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return f"image '{image}' has no tag (implicitly :latest)"
    if last.endswith(":latest"):
        return f"image '{image}' uses the mutable :latest tag"
    return None


_QTY = re.compile(r"^([+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)([a-zA-Z]*)$")
_SUFFIX = {"": 1, "m": 1e-3, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "E": 1e18,
           "Ki": 2 ** 10, "Mi": 2 ** 20, "Gi": 2 ** 30, "Ti": 2 ** 40, "Pi": 2 ** 50, "Ei": 2 ** 60, "n": 1e-9, "u": 1e-6}


def parse_quantity(value: Any) -> float | None:
    """A Kubernetes quantity (``250m``, ``1.5``, ``512Mi``) as a number; None if unreadable."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    m = _QTY.match(str(value).strip())
    if not m or m.group(2) not in _SUFFIX:
        return None
    return float(m.group(1)) * _SUFFIX[m.group(2)]


# --- workload basics -------------------------------------------------------------------------

def check_workload(doc: dict[str, Any], file: str, line: int) -> list[Finding]:
    """Resource, image-tag and readiness-probe checks for one workload manifest."""
    kind = doc.get("kind", "")
    name = f"{kind}/{(doc.get('metadata') or {}).get('name', '?')}"
    spec = _pod_spec(doc)
    if not spec:
        return []
    out: list[Finding] = []
    groups = [("containers", c) for c in spec.get("containers") or []]
    groups += [("initContainers", c) for c in spec.get("initContainers") or []]
    for group, c in groups:
        cname = f"{name}[{c.get('name', '?')}]"
        res = c.get("resources") or {}
        requests, limits = res.get("requests") or {}, res.get("limits") or {}
        for r in ("cpu", "memory"):
            if r not in requests:
                out.append(Finding(file, line, Level.CRITICAL, "missing-request", cname, f"no {r} request"))
        if "memory" not in limits:
            out.append(Finding(file, line, Level.CRITICAL, "missing-limit", cname, "no memory limit (OOM blast radius unbounded)"))
        if "cpu" not in limits:
            out.append(Finding(file, line, Level.WARNING, "missing-limit", cname,
                               "no cpu limit (ok if deliberate to avoid throttling; document it)"))
        problem = _image_tag_problem(str(c.get("image", "")))
        if problem:
            out.append(Finding(file, line, Level.CRITICAL, "mutable-image-tag", cname, problem))
        if group == "containers" and kind not in {"Job", "CronJob"} and "readinessProbe" not in c:
            level = Level.CRITICAL if kind in SERVING_KINDS else Level.WARNING
            out.append(Finding(file, line, level, "missing-readiness-probe", cname, "no readinessProbe"))
    return out


_PROBES = ("readinessProbe", "livenessProbe", "startupProbe")


def _probe_port(probe: dict[str, Any]) -> Any:
    for k in ("httpGet", "tcpSocket", "grpc"):
        if isinstance(probe.get(k), dict):
            return probe[k].get("port")
    return None


def check_probes_and_limits(o: Obj) -> list[Finding]:
    """Liveness/startup probe mistakes and limits below requests (whole workloads only)."""
    spec = _pod_spec(o.doc)
    if not spec:
        return []
    base = _pod_path(o.kind)
    out: list[Finding] = []
    for group, i, c in _containers(spec):
        cname = f"{o.kind}/{o.name}[{c.get('name', '?')}]{o.where}"
        cpath = (*base, group, i)
        res = c.get("resources") or {}
        req, lim = res.get("requests") or {}, res.get("limits") or {}
        for r in ("cpu", "memory"):
            a, b = parse_quantity(req.get(r)), parse_quantity(lim.get(r))
            if a is not None and b is not None and b < a:
                out.append(Finding(o.file, o.at(*cpath, "resources", "limits", r), Level.CRITICAL,
                                   "limit-below-request", cname, f"{r} limit {lim[r]} is below the request {req[r]}"))
        if group != "containers":
            continue
        live, ready, start = (c.get(p) if isinstance(c.get(p), dict) else None for p in
                              ("livenessProbe", "readinessProbe", "startupProbe"))
        if live and ready and live == ready:
            out.append(Finding(o.file, o.at(*cpath, "livenessProbe"), Level.WARNING, "liveness-same-as-readiness", cname,
                               "livenessProbe is identical to readinessProbe: when a dependency is slow, Kubernetes "
                               "restarts pods that only needed to stop taking traffic"))
        if live and not start:
            delay = live.get("initialDelaySeconds", 0) or 0
            window = (live.get("failureThreshold", 3) or 3) * (live.get("periodSeconds", 10) or 10)
            if isinstance(delay, (int, float)) and isinstance(window, (int, float)) and delay + window < 15:
                out.append(Finding(o.file, o.at(*cpath, "livenessProbe"), Level.WARNING, "liveness-kills-slow-start",
                                   cname, f"no startupProbe and the liveness probe gives up after {delay + window:g}s: "
                                   "a slow start is killed and restarted in a loop"))
        if start and not live:
            out.append(Finding(o.file, o.at(*cpath, "startupProbe"), Level.WARNING, "startup-probe-without-liveness",
                               cname, "startupProbe is set but there is no livenessProbe for it to gate"))
        names = {p.get("name") for p in c.get("ports") or [] if isinstance(p, dict) and p.get("name")}
        for p in _PROBES:
            probe = c.get(p)
            if not isinstance(probe, dict):
                continue
            t, period = probe.get("timeoutSeconds"), probe.get("periodSeconds", 10)
            if isinstance(t, (int, float)) and isinstance(period, (int, float)) and t > period:
                out.append(Finding(o.file, o.at(*cpath, p, "timeoutSeconds"), Level.WARNING, "probe-timeout-over-period",
                                   cname, f"{p}.timeoutSeconds {t} is longer than periodSeconds {period}"))
            port = _probe_port(probe)
            if isinstance(port, str) and not port.isdigit() and port not in names:
                out.append(Finding(o.file, o.at(*cpath, p), Level.CRITICAL, "probe-unknown-port", cname,
                                   f"{p} uses port '{port}', which the container doesn't declare: the probe always fails"))
    return out


def _walk(node: Any, path: str = "") -> Iterator[tuple[str, Any]]:
    if isinstance(node, dict):
        for k, v in node.items():
            sub = f"{path}.{k}" if path else str(k)
            yield sub, v
            yield from _walk(v, sub)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk(v, f"{path}[{i}]")


def check_zero_timeouts(doc: Any, file: str, line: int, resource: str) -> list[Finding]:
    """Flag any key containing 'timeout' whose value is zero."""
    return [
        Finding(file, line, Level.CRITICAL, "zero-timeout", resource, f"{path} is {value!r} (disabled or invalid timeout)")
        for path, value in _walk(doc)
        if "timeout" in path.rsplit(".", 1)[-1].lower() and not isinstance(value, (dict, list, bool)) and value in _ZERO
    ]


# --- resilience --------------------------------------------------------------------------------

def _labels_match(selector: dict[str, Any] | None, labels: dict[str, Any]) -> bool:
    if not isinstance(selector, dict):
        return False
    ml = selector.get("matchLabels") or {}
    exprs = selector.get("matchExpressions") or []
    if not ml and not exprs:
        return False
    if any(labels.get(k) != v for k, v in ml.items()):
        return False
    for e in exprs:
        if not isinstance(e, dict):
            return False
        key, op, vals = e.get("key"), e.get("operator"), e.get("values") or []
        if op == "In" and labels.get(key) not in vals:
            return False
        if op == "NotIn" and labels.get(key) in vals:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
    return True


def _pct_or_int(value: Any, replicas: int) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    m = re.fullmatch(r"(\d+)%", str(value).strip())
    if m:
        return int(int(m.group(1)) * replicas / 100)
    return None


def check_resilience(objs: list[Obj]) -> list[Finding]:
    """Replicas, PodDisruptionBudgets, spread and rollout strategy (needs every object)."""
    pdbs = [o for o in objs if o.kind == "PodDisruptionBudget"]
    hpas = {}
    for o in objs:
        if o.kind == "HorizontalPodAutoscaler":
            ref = (o.doc.get("spec") or {}).get("scaleTargetRef") or {}
            hpas[(o.namespace, ref.get("kind"), ref.get("name"))] = o
    out: list[Finding] = []
    for o in objs:
        if o.kind not in SERVING_KINDS or o.is_patch:
            continue
        spec = o.doc.get("spec") or {}
        tmpl = spec.get("template") or {}
        labels = (tmpl.get("metadata") or {}).get("labels") or {}
        pod = tmpl.get("spec") or {}
        hpa = hpas.get((o.namespace, o.kind, o.name))
        replicas_raw = spec.get("replicas", 1)
        if hpa is not None:
            replicas_raw = (hpa.doc.get("spec") or {}).get("minReplicas", 1)
        replicas = replicas_raw if isinstance(replicas_raw, int) and not isinstance(replicas_raw, bool) else None
        res = o.resource
        if replicas is not None and replicas < 2:
            where = "the HPA's minReplicas" if hpa is not None else "replicas"
            out.append(Finding(o.file, o.at("spec", "replicas") if hpa is None else o.line, Level.WARNING,
                               "single-replica", res, f"{where} is {replicas}: one pod restart or node drain is an outage"))
        many = replicas is None or replicas >= 2
        if many and not any(p.namespace == o.namespace and _labels_match((p.doc.get("spec") or {}).get("selector"), labels)
                            for p in pdbs):
            out.append(Finding(o.file, o.line, Level.WARNING, "no-pdb", res,
                               "no PodDisruptionBudget selects these pods: a node drain can stop all of them at once"))
        aff = (pod.get("affinity") or {}).get("podAntiAffinity")
        if many and not pod.get("topologySpreadConstraints") and not aff:
            out.append(Finding(o.file, o.at(*_pod_path(o.kind)), Level.WARNING, "no-spread", res,
                               "no topologySpreadConstraints or podAntiAffinity: every replica can land on one node"))
        if o.kind == "Deployment":
            strat = spec.get("strategy") or {}
            if strat.get("type") == "Recreate":
                out.append(Finding(o.file, o.at("spec", "strategy", "type"), Level.WARNING, "unsafe-rollout", res,
                                   "strategy Recreate stops every pod before the new version starts"))
            ru = strat.get("rollingUpdate") or {}
            n = replicas if replicas is not None else 1
            mu = _pct_or_int(ru.get("maxUnavailable"), n) if "maxUnavailable" in ru else None
            ms = _pct_or_int(ru.get("maxSurge"), n) if "maxSurge" in ru else None
            if mu is not None and n and mu >= n:
                out.append(Finding(o.file, o.at("spec", "strategy", "rollingUpdate", "maxUnavailable"), Level.CRITICAL,
                                   "unsafe-rollout", res,
                                   f"maxUnavailable {ru['maxUnavailable']} lets the rollout take down all {n} replicas"))
            if mu == 0 and ms == 0:
                out.append(Finding(o.file, o.at("spec", "strategy", "rollingUpdate"), Level.CRITICAL, "unsafe-rollout",
                                   res, "maxSurge and maxUnavailable are both 0: the rollout can never progress"))
    return out


# --- security ----------------------------------------------------------------------------------

SECRET_NAME = re.compile(r"(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|auth[_-]?key)",
                         re.IGNORECASE)
_NOT_SECRET = re.compile(r"(_|-)(file|path|url|endpoint|name|dir|ref|enabled|header|ttl|length|id)$", re.IGNORECASE)
_SECRET_ARG = re.compile(r"--?(password|passwd|token|secret|api-key|apikey)[=\s]+(?![$\"'{(<]|\s*$)\S", re.IGNORECASE)
_DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "BPF"}


def _secret_name(name: str) -> bool:
    return bool(SECRET_NAME.search(name)) and not _NOT_SECRET.search(name)


def _literal_secret(value: Any) -> bool:
    s = str(value).strip() if value is not None else ""
    return bool(s) and not s.startswith(("$(", "${", "{{", "<")) and s.lower() not in {"changeme", "redacted", "none", "null"}


def check_security(o: Obj) -> list[Finding]:
    """Pod security for one workload. Patches get only the checks for a value set badly."""
    spec = _pod_spec(o.doc)
    if not spec:
        return []
    base = _pod_path(o.kind)
    out: list[Finding] = []
    res = o.resource
    for key, what in (("hostNetwork", "network"), ("hostPID", "process list"), ("hostIPC", "IPC")):
        if spec.get(key) is True:
            out.append(Finding(o.file, o.at(*base, key), Level.CRITICAL, "host-namespace", res,
                               f"{key}: true shares the node's {what} with the pod"))
    for i, v in enumerate(spec.get("volumes") or []):
        if isinstance(v, dict) and isinstance(v.get("hostPath"), dict):
            path = str(v["hostPath"].get("path", "?"))
            level = Level.CRITICAL if path in ("/", "/etc", "/var/run/docker.sock", "/run/containerd/containerd.sock") \
                else Level.WARNING
            out.append(Finding(o.file, o.at(*base, "volumes", i), level, "host-path", res,
                               f"volume '{v.get('name', '?')}' mounts the node's {path}"))
    pod_sc = spec.get("securityContext") or {}
    for group, i, c in _containers(spec):
        cname = f"{o.kind}/{o.name}[{c.get('name', '?')}]{o.where}"
        cpath = (*base, group, i)
        sc = c.get("securityContext") or {}
        if sc.get("privileged") is True:
            out.append(Finding(o.file, o.at(*cpath, "securityContext", "privileged"), Level.CRITICAL,
                               "privileged-container", cname, "privileged: true gives the container root on the node"))
        if sc.get("allowPrivilegeEscalation") is True:
            out.append(Finding(o.file, o.at(*cpath, "securityContext", "allowPrivilegeEscalation"), Level.WARNING,
                               "privilege-escalation", cname, "allowPrivilegeEscalation: true"))
        caps = [str(x).upper().removeprefix("CAP_") for x in ((sc.get("capabilities") or {}).get("add") or [])]
        bad = sorted(set(caps) & _DANGEROUS_CAPS)
        if bad:
            out.append(Finding(o.file, o.at(*cpath, "securityContext", "capabilities", "add"), Level.CRITICAL,
                               "dangerous-capability", cname, f"adds {', '.join(bad)}"))
        for j, p in enumerate(c.get("ports") or []):
            if isinstance(p, dict) and p.get("hostPort"):
                out.append(Finding(o.file, o.at(*cpath, "ports", j, "hostPort"), Level.WARNING, "host-port", cname,
                                   f"binds the node's port {p['hostPort']}"))
        user = sc.get("runAsUser", pod_sc.get("runAsUser"))
        non_root = sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
        numeric_user = isinstance(user, int) and not isinstance(user, bool)
        if numeric_user and user == 0:
            line = o.at(*cpath, "securityContext", "runAsUser") if "runAsUser" in sc \
                else o.at(*base, "securityContext", "runAsUser")
            out.append(Finding(o.file, line, Level.CRITICAL, "run-as-root", cname, "runAsUser: 0 runs the container as root"))
        elif not o.is_patch and non_root is not True and not (numeric_user and user > 0):
            out.append(Finding(o.file, o.at(*cpath), Level.WARNING, "run-as-root", cname,
                               "nothing sets runAsNonRoot: true or a non-zero runAsUser, so it runs as root if the image does"))
        for j, e in enumerate(c.get("env") or []):
            if isinstance(e, dict) and "value" in e and _secret_name(str(e.get("name", ""))) and _literal_secret(e["value"]):
                out.append(Finding(o.file, o.at(*cpath, "env", j, "value"), Level.CRITICAL, "plaintext-secret", cname,
                                   f"env {e.get('name')} has its value written in the manifest (value not shown)"))
        for key in ("command", "args"):
            for j, a in enumerate(c.get(key) or []):
                if isinstance(a, str) and _SECRET_ARG.search(a):
                    out.append(Finding(o.file, o.at(*cpath, key, j), Level.CRITICAL, "plaintext-secret", cname,
                                       f"{key}[{j}] passes a secret on the command line (value not shown)"))
    return out


def check_secret_objects(o: Obj) -> list[Finding]:
    """Secrets committed in plain text: a Secret's data, and secret-like ConfigMap keys."""
    out: list[Finding] = []
    if o.kind == "Secret":
        for section in ("data", "stringData"):
            data = o.doc.get(section) or {}
            if isinstance(data, dict):
                keys = [str(k) for k, v in data.items() if _literal_secret(v)]
                if keys:
                    out.append(Finding(o.file, o.at(section), Level.CRITICAL, "plaintext-secret", o.resource,
                                       f"Secret {section} holds {len(keys)} value(s) in Git ({', '.join(keys[:5])}); "
                                       "base64 is not encryption"))
    elif o.kind == "ConfigMap":
        data = o.doc.get("data") or {}
        if isinstance(data, dict):
            for k, v in data.items():
                if _secret_name(str(k)) and _literal_secret(v) and "\n" not in str(v):
                    out.append(Finding(o.file, o.at("data", k), Level.CRITICAL, "plaintext-secret", o.resource,
                                       f"ConfigMap key {k} looks like a secret (value not shown); ConfigMaps aren't secret"))
    return out


def check_rbac(o: Obj) -> list[Finding]:
    """Wildcards, secrets access, escalation verbs and cluster-admin bindings."""
    out: list[Finding] = []
    if o.kind in ("Role", "ClusterRole"):
        for i, r in enumerate(o.doc.get("rules") or []):
            if not isinstance(r, dict):
                continue
            verbs = [str(v) for v in r.get("verbs") or []]
            resources = [str(v) for v in r.get("resources") or []]
            groups = [str(v) for v in r.get("apiGroups") or []]
            where = o.at("rules", i)
            if "*" in verbs or "*" in resources or "*" in groups:
                wild = [n for n, v in (("verbs", verbs), ("resources", resources), ("apiGroups", groups)) if "*" in v]
                out.append(Finding(o.file, where, Level.CRITICAL, "broad-rbac", o.resource,
                                   f"rule {i} uses '*' for {', '.join(wild)}"))
            elif "secrets" in resources and set(verbs) & {"get", "list", "watch"} and o.kind == "ClusterRole":
                out.append(Finding(o.file, where, Level.WARNING, "broad-rbac", o.resource,
                                   "can read secrets in every namespace"))
            esc = sorted(set(verbs) & {"escalate", "bind", "impersonate"})
            if esc:
                out.append(Finding(o.file, where, Level.WARNING, "broad-rbac", o.resource,
                                   f"rule {i} grants {', '.join(esc)}"))
    elif o.kind in ("RoleBinding", "ClusterRoleBinding"):
        ref = o.doc.get("roleRef") or {}
        if ref.get("name") == "cluster-admin":
            out.append(Finding(o.file, o.at("roleRef", "name"), Level.CRITICAL, "broad-rbac", o.resource,
                               "binds cluster-admin"))
        for i, s in enumerate(o.doc.get("subjects") or []):
            if isinstance(s, dict) and s.get("name") in ("system:anonymous", "system:unauthenticated"):
                out.append(Finding(o.file, o.at("subjects", i), Level.CRITICAL, "broad-rbac", o.resource,
                                   f"grants a role to {s['name']}"))
    return out


# --- alerts and SLOs ---------------------------------------------------------------------------

def _rule_groups(doc: dict[str, Any]) -> list[dict[str, Any]]:
    if doc.get("kind") == "PrometheusRule":
        return (doc.get("spec") or {}).get("groups") or []
    groups = doc.get("groups")
    return groups if isinstance(groups, list) else []


_ALERT_LINE = re.compile(r"^\s*(?:-\s*)?(?:alert|record):\s*['\"]?([^'\"\s#]+)")


def _alert_lines(text: str, first_line: int) -> dict[str, int]:
    """Line number of each ``alert:``/``record:`` name in ``text`` (first occurrence), offset by ``first_line``."""
    lines: dict[str, int] = {}
    for n, row in enumerate(text.splitlines()):
        m = _ALERT_LINE.match(row)
        if m:
            lines.setdefault(m.group(1), first_line + n)
    return lines


@dataclass
class RuleRef:
    """One alerting or recording rule and where it is."""

    file: str
    line: int
    rule: dict[str, Any]
    where: str = ""
    source_file: Path | None = None

    @property
    def name(self) -> str:
        return str(self.rule.get("alert") or self.rule.get("record") or "?")

    @property
    def is_alert(self) -> bool:
        return "alert" in self.rule

    @property
    def resource(self) -> str:
        return f"{'alert' if self.is_alert else 'record'}/{self.name}{self.where}"


def collect_rules(doc: dict[str, Any], file: str, line: int, alert_lines: dict[str, int] | None = None,
                  where: str = "", source_file: Path | None = None) -> list[RuleRef]:
    out = []
    for group in _rule_groups(doc):
        if not isinstance(group, dict):
            continue
        for rule in group.get("rules") or []:
            if isinstance(rule, dict) and ("alert" in rule or "record" in rule):
                name = str(rule.get("alert") or rule.get("record"))
                out.append(RuleRef(file, (alert_lines or {}).get(name, line), rule, where, source_file))
    return out


def _inside(root: Path, rel: str) -> Path | None:
    """``root/rel`` resolved, if it stays inside ``root``."""
    try:
        p = (root / rel).resolve()
    except (OSError, ValueError):
        return None
    return p if p.is_relative_to(root.resolve()) else None


def _missing(root: Path, rel: str) -> bool:
    p = _inside(root, rel)
    return p is None or not p.is_file()


def check_alert_rules(doc: dict[str, Any], file: str, line: int, root: Path,
                      alert_lines: dict[str, int] | None = None, where: str = "") -> list[Finding]:
    """Alert rules need a runbook; ``adr`` annotations must point at an existing file."""
    out: list[Finding] = []
    for ref in collect_rules(doc, file, line, alert_lines, where):
        if not ref.is_alert:
            continue
        ann = ref.rule.get("annotations") or {}
        if not ann.get("runbook_url"):
            out.append(Finding(file, ref.line, Level.WARNING, "missing-runbook", ref.resource,
                               "alert has no runbook_url annotation"))
        adr = ann.get("adr")
        if adr and not re.match(r"https?://", str(adr)) and _missing(root, str(adr)):
            out.append(Finding(file, ref.line, Level.WARNING, "unlinked-adr", ref.resource,
                               f"adr annotation points to missing file {adr}"))
    return out


def _runbook_path(url: str, opts: ScanOptions) -> str | None:
    """The repo path a runbook_url names, or None for an external link."""
    if opts.runbook_base_url and url.startswith(opts.runbook_base_url):
        return url[len(opts.runbook_base_url):].lstrip("/").split("#", 1)[0]
    if url.startswith("file://"):
        return url[len("file://"):]
    if re.match(r"[a-z][a-z0-9+.-]*:", url, re.IGNORECASE):
        return None
    return url.split("#", 1)[0]


def check_rule_details(refs: list[RuleRef], root: Path, opts: ScanOptions, jobs: set[str] | None,
                       report: Report, promql: Any = None) -> list[Finding]:
    """PromQL validity, unscraped jobs, service labels and runbook files for every rule."""
    from sre_kit.promql import job_matchers, validate

    check = promql or validate
    out: list[Finding] = []
    unscraped_unknown = False
    for ref in refs:
        expr = ref.rule.get("expr")
        if expr is None or str(expr).strip() == "":
            out.append(Finding(ref.file, ref.line, Level.CRITICAL, "invalid-promql", ref.resource, "rule has no expr"))
            continue
        expr = str(expr)
        problem = check(expr)
        if problem:
            out.append(Finding(ref.file, ref.line, Level.CRITICAL, "invalid-promql", ref.resource, f"PromQL: {problem}"))
            continue
        matchers = job_matchers(expr)
        if matchers and jobs is None:
            unscraped_unknown = True
        for op, value in matchers if jobs is not None else []:
            if op == "=" and value not in jobs:
                out.append(Finding(ref.file, ref.line, Level.WARNING, "unscraped-job", ref.resource,
                                   f"queries job=\"{value}\", which no scrape config in the scanned folders defines"))
            elif op == "=~":
                try:
                    rx = re.compile(f"^(?:{value})$")
                except re.error:
                    continue
                if not any(rx.match(j) for j in jobs):
                    out.append(Finding(ref.file, ref.line, Level.WARNING, "unscraped-job", ref.resource,
                                       f"queries job=~\"{value}\", which matches no scrape job in the scanned folders"))
        if not ref.is_alert:
            continue
        labels = ref.rule.get("labels") or {}
        if not labels.get(opts.service_label) and not re.search(rf"\b{re.escape(opts.service_label)}\b", expr):
            out.append(Finding(ref.file, ref.line, Level.WARNING, "missing-service-label", ref.resource,
                               f"no {opts.service_label} label, and the expression doesn't keep one"))
        url = str((ref.rule.get("annotations") or {}).get("runbook_url") or "")
        rel = _runbook_path(url, opts) if url else None
        if rel:
            bases = [root] + ([ref.source_file.parent] if ref.source_file else [])
            if all(_missing(b, rel) or not (b / rel).resolve().is_relative_to(root.resolve()) for b in bases):
                out.append(Finding(ref.file, ref.line, Level.WARNING, "missing-runbook-file", ref.resource,
                                   f"runbook_url points to {rel}, which isn't in the scanned folders"))
    if unscraped_unknown:
        report.unknown("alerts", "scrape jobs", "No scrape configuration (prometheus.yml scrape_configs, "
                       "ServiceMonitor or PodMonitor) in the scanned folders, so queries by job weren't checked")
    return out


def _jobs_of(cfg: Any) -> set[str] | None:
    if isinstance(cfg, dict) and isinstance(cfg.get("scrape_configs"), list):
        return {str(s["job_name"]) for s in cfg["scrape_configs"] if isinstance(s, dict) and s.get("job_name")}
    return None


def scrape_jobs(objs: list[Obj], extra: tuple[str, ...] = ()) -> set[str] | None:
    """Job names the scanned folders scrape; None when there is nothing to tell from."""
    jobs: set[str] = set(extra)
    found = bool(extra)
    for o in objs:
        direct = _jobs_of(o.doc)
        if direct is not None:
            found, jobs = True, jobs | direct
        if o.kind == "ServiceMonitor":
            found = True
            spec = o.doc.get("spec") or {}
            jobs.add(o.name)
            jobs |= {str(v) for v in ((spec.get("selector") or {}).get("matchLabels") or {}).values()}
        elif o.kind == "PodMonitor":
            found = True
            jobs |= {o.name, f"{o.namespace}/{o.name}" if o.namespace else o.name}
        elif o.kind == "ConfigMap":
            for k, text in (o.doc.get("data") or {}).items():
                if isinstance(text, str) and "scrape_configs" in text and str(k).endswith((".yml", ".yaml")):
                    try:
                        sub = _jobs_of(yaml.safe_load(text))
                    except yaml.YAMLError:
                        continue
                    if sub is not None:
                        found, jobs = True, jobs | sub
    return jobs if found else None


# --- Terraform ---------------------------------------------------------------------------------

_OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
_WEB_PORTS = {80, 443}


def _ports(block: hcl.Block) -> set[int] | None:
    a, b = block.get("from_port"), block.get("to_port")
    if isinstance(a, int) and isinstance(b, int) and 0 <= a <= b and b - a < 100:
        return set(range(a, b + 1))
    return None


def _open_level(ports: set[int] | None) -> Level:
    return Level.WARNING if ports and ports <= _WEB_PORTS else Level.CRITICAL


def _port_text(ports: set[int] | None) -> str:
    if not ports:
        return "all ports"
    lo, hi = min(ports), max(ports)
    return f"port {lo}" if lo == hi else f"ports {lo}-{hi}"


def _list(v: Any) -> list[Any]:
    return v if isinstance(v, list) else []


def _gcp_ports(b: hcl.Block) -> set[int] | None:
    ports: set[int] = set()
    for al in b.children("allow"):
        ps = al.get("ports")
        if not isinstance(ps, list) or not ps:
            return None
        for p in ps:
            if not str(p).isdigit():
                return None
            ports.add(int(p))
    return ports or None


_STATEFUL = ("aws_db_instance", "aws_rds_cluster", "aws_docdb_cluster", "aws_neptune_cluster")
_ENCRYPT_ATTR = {"aws_ebs_volume": "encrypted", "aws_efs_file_system": "encrypted", "aws_redshift_cluster": "encrypted",
                 "aws_elasticache_replication_group": "at_rest_encryption_enabled"}


def check_terraform(root_block: hcl.Block, file: str, report: Report) -> list[Finding]:
    out: list[Finding] = []

    def unresolved(addr: str, attr: str, value: Any) -> None:
        report.unknown("terraform", f"{file}: {addr}.{attr}", f"set from {value}; the kit doesn't evaluate variables")

    def open_rule(line: int, addr: str, cidrs: set[str], ports: set[int] | None) -> None:
        out.append(Finding(file, line, _open_level(ports), "open-network-rule", addr,
                           f"ingress allows {', '.join(sorted(cidrs))} on {_port_text(ports)}"))

    for b in root_block.blocks:
        if b.type == "module":
            report.unknown("terraform", f"{file}: module {b.labels[0] if b.labels else '?'}",
                           "modules are not followed; scan the module's folder too")
            continue
        if b.type != "resource" or len(b.labels) < 2:
            continue
        rtype, addr = b.labels[0], f"{b.labels[0]}.{b.labels[1]}"
        report.count("terraform_resources")
        if rtype == "aws_security_group":
            for ing in b.children("ingress"):
                cidrs = (set(_list(ing.get("cidr_blocks"))) | set(_list(ing.get("ipv6_cidr_blocks")))) & _OPEN_CIDRS
                if cidrs:
                    open_rule(ing.line_of("cidr_blocks"), addr, cidrs, _ports(ing))
        elif rtype == "aws_security_group_rule" and b.get("type") == "ingress":
            cidrs = (set(_list(b.get("cidr_blocks"))) | set(_list(b.get("ipv6_cidr_blocks")))) & _OPEN_CIDRS
            if cidrs:
                open_rule(b.line_of("cidr_blocks"), addr, cidrs, _ports(b))
        elif rtype == "aws_vpc_security_group_ingress_rule":
            for attr in ("cidr_ipv4", "cidr_ipv6"):
                if b.get(attr) in _OPEN_CIDRS:
                    open_rule(b.line_of(attr), addr, {b.get(attr)}, _ports(b))
        elif rtype == "google_compute_firewall" and str(b.get("direction", "INGRESS")).upper() == "INGRESS":
            cidrs = set(_list(b.get("source_ranges"))) & _OPEN_CIDRS
            if cidrs and b.children("allow"):
                open_rule(b.line_of("source_ranges"), addr, cidrs, _gcp_ports(b))
        elif rtype == "azurerm_network_security_rule":
            src = str(b.get("source_address_prefix", ""))
            if str(b.get("direction", "")).lower() == "inbound" and str(b.get("access", "")).lower() == "allow" and \
                    src in ("*", "0.0.0.0/0", "Internet", "Any"):
                out.append(Finding(file, b.line_of("source_address_prefix"), Level.CRITICAL, "open-network-rule", addr,
                                   f"inbound allow from {src}"))
        if rtype in _STATEFUL:
            dp = b.get("deletion_protection")
            if isinstance(dp, hcl.Expr):
                unresolved(addr, "deletion_protection", dp)
            elif dp is not True:
                out.append(Finding(file, b.line_of("deletion_protection"), Level.CRITICAL, "deletion-protection-off", addr,
                                   "deletion_protection is " + ("false" if dp is False else "not set (defaults to false)")))
            sfs = b.get("skip_final_snapshot")
            if isinstance(sfs, hcl.Expr):
                unresolved(addr, "skip_final_snapshot", sfs)
            elif sfs is True:
                out.append(Finding(file, b.line_of("skip_final_snapshot"), Level.CRITICAL, "no-final-snapshot", addr,
                                   "skip_final_snapshot = true: deleting it keeps no backup"))
            enc = b.get("storage_encrypted")
            if isinstance(enc, hcl.Expr):
                unresolved(addr, "storage_encrypted", enc)
            elif enc is not True and not b.get("replicate_source_db"):
                out.append(Finding(file, b.line_of("storage_encrypted"), Level.CRITICAL, "unencrypted-storage", addr,
                                   "storage_encrypted is " + ("false" if enc is False else "not set (defaults to false)")))
        elif rtype == "google_sql_database_instance":
            dp = b.get("deletion_protection")
            if dp is False:
                out.append(Finding(file, b.line_of("deletion_protection"), Level.CRITICAL, "deletion-protection-off", addr,
                                   "deletion_protection = false"))
            elif isinstance(dp, hcl.Expr):
                unresolved(addr, "deletion_protection", dp)
        elif rtype == "aws_dynamodb_table":
            dp = b.get("deletion_protection_enabled")
            if isinstance(dp, hcl.Expr):
                unresolved(addr, "deletion_protection_enabled", dp)
            elif dp is not True:
                out.append(Finding(file, b.line_of("deletion_protection_enabled"), Level.WARNING,
                                   "deletion-protection-off", addr, "deletion_protection_enabled is not true"))
        elif rtype in ("aws_lb", "aws_alb") and b.get("enable_deletion_protection") is False:
            out.append(Finding(file, b.line_of("enable_deletion_protection"), Level.WARNING, "deletion-protection-off",
                               addr, "enable_deletion_protection = false"))
        if rtype in _ENCRYPT_ATTR:
            attr = _ENCRYPT_ATTR[rtype]
            v = b.get(attr)
            if isinstance(v, hcl.Expr):
                unresolved(addr, attr, v)
            elif v is not True:
                out.append(Finding(file, b.line_of(attr), Level.CRITICAL, "unencrypted-storage", addr,
                                   f"{attr} is " + ("false" if v is False else "not set")))
        for path, (value, line) in hcl.flatten(b).items():
            last = path.rsplit(".", 1)[-1]
            if rtype not in _ENCRYPT_ATTR and "ebs" in path and last == "encrypted" and value is False:
                out.append(Finding(file, line, Level.CRITICAL, "unencrypted-storage", addr, f"{path} = false"))
            if ("timeout" in last.lower() or path.startswith("timeouts.")) and not isinstance(value, (bool, hcl.Expr)) \
                    and value in _ZERO:
                out.append(Finding(file, line, Level.CRITICAL, "zero-timeout", addr, f"{path} = 0 (disabled timeout)"))
    return out


def scan_terraform(path: Path, root: Path, report: Report | None = None) -> list[Finding]:
    """Parse one ``.tf`` file as HCL and run the Terraform checks."""
    report = report if report is not None else Report()
    rel = _rel(path, root)
    try:
        parsed = hcl.parse(path.read_text())
    except hcl.HCLError as exc:
        return [Finding(rel, exc.line, Level.CRITICAL, "hcl-parse-error", rel, str(exc))]
    except (OSError, UnicodeDecodeError) as exc:
        return [Finding(rel, 1, Level.CRITICAL, "hcl-parse-error", rel, f"can't read the file: {type(exc).__name__}")]
    return check_terraform(parsed, rel, report)


# --- files -------------------------------------------------------------------------------------

_KUSTOMIZATION_NAMES = {"kustomization.yaml", "kustomization.yml", "Kustomization"}


def kustomize_patch_files(files: list[Path]) -> set[Path]:
    """Resolved paths of files that a kustomization in ``files`` lists as a patch."""
    out: set[Path] = set()
    for f in files:
        if f.name not in _KUSTOMIZATION_NAMES:
            continue
        try:
            doc = yaml.safe_load(f.read_text())
        except (yaml.YAMLError, OSError, UnicodeDecodeError):
            continue
        if not isinstance(doc, dict):
            continue
        refs: list[Any] = []
        for key in ("patches", "patchesJson6902"):
            refs += [p.get("path") for p in doc.get(key) or [] if isinstance(p, dict)]
        refs += [p for p in doc.get("patchesStrategicMerge") or [] if isinstance(p, str)]
        for ref in refs:
            if isinstance(ref, str) and "\n" not in ref:
                out.add((f.parent / ref).resolve())
    return out


def helm_template_files(files: list[Path]) -> set[Path]:
    """Files under a Helm chart's ``templates/`` (Go templates, checked only once rendered)."""
    charts = {f.parent for f in files if f.name == "Chart.yaml"}
    return {f for f in files if any(f.is_relative_to(c / "templates") for c in charts)}


def _rel(path: Path, root: Path) -> str:
    return str(path.relative_to(root)) if path.is_relative_to(root) else str(path)


def _node_alert_lines(node: yaml.Node, text: str) -> dict[str, int]:
    """Alert lines inside one YAML document of ``text``."""
    lines = text.splitlines()
    start, end = node.start_mark.line, node.end_mark.line
    return _alert_lines("\n".join(lines[start:end + 1]), start + 1)


def _configmap_rules(o: Obj, findings: list[Finding], source: Path | None) -> list[RuleRef]:
    """Prometheus rule files embedded as YAML strings in a ConfigMap's ``data``."""
    out: list[RuleRef] = []
    data = o.doc.get("data") or {}
    if not isinstance(data, dict):
        return out
    value_lines: dict[str, int] = {}
    if isinstance(o.node, yaml.MappingNode):
        for key_node, value_node in o.node.value:
            if getattr(key_node, "value", None) == "data" and isinstance(value_node, yaml.MappingNode):
                for k, v in value_node.value:
                    # block scalars ("|") start on the next line
                    value_lines[str(k.value)] = v.start_mark.line + (2 if getattr(v, "style", None) in ("|", ">") else 1)
    for key, text in data.items():
        if not isinstance(text, str) or not str(key).endswith((".yml", ".yaml", ".rules")):
            continue
        first = value_lines.get(str(key), o.line)
        try:
            embedded = list(yaml.safe_load_all(text))
        except yaml.YAMLError as exc:
            mark = getattr(exc, "problem_mark", None)
            findings.append(Finding(o.file, first + (mark.line if mark else 0), Level.CRITICAL, "yaml-parse-error",
                                    f"ConfigMap/{o.name}[{key}]", "embedded YAML: " + str(exc).splitlines()[0]))
            continue
        for sub in embedded:
            if isinstance(sub, dict):
                out += collect_rules(sub, o.file, first, _alert_lines(text, first),
                                     f" (ConfigMap/{o.name}[{key}])", source)
    return out


def load_yaml_text(text: str, rel: str, *, is_patch: bool = False, where: str = "",
                   findings: list[Finding] | None = None) -> list[Obj]:
    """Every mapping document of ``text`` as an :class:`Obj`; a parse error becomes a finding."""
    try:
        nodes = list(yaml.compose_all(text))
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        if findings is not None:
            findings.append(Finding(rel, (mark.line + 1) if mark else 1, Level.CRITICAL, "yaml-parse-error", rel,
                                    str(exc).splitlines()[0]))
        return []
    out = []
    for node in nodes:
        if node is None:
            continue
        try:
            doc = yaml.safe_load(yaml.serialize(node))
        except yaml.YAMLError:
            continue
        if isinstance(doc, dict):
            out.append(Obj(rel, node.start_mark.line + 1, doc, node, is_patch, where))
    return out


def check_objects(objs: list[Obj], root: Path, opts: ScanOptions, report: Report, *,
                  text_of: dict[str, str] | None = None, promql: Any = None,
                  source_of: dict[str, Path] | None = None) -> list[Finding]:
    """Run every YAML check over loaded objects (per object, then across objects)."""
    out: list[Finding] = []
    refs: list[RuleRef] = []
    for o in objs:
        if o.kind in WORKLOAD_KINDS:
            report.count("workloads")
            if not o.is_patch:
                out += [Finding(f.file, f.line, f.level, f.rule, f.resource + o.where, f.message)
                        for f in check_workload(o.doc, o.file, o.line)]
                out += check_probes_and_limits(o)
            out += check_security(o)
        out += check_zero_timeouts(o.doc, o.file, o.line, o.resource)
        out += check_secret_objects(o)
        out += check_rbac(o)
        text = (text_of or {}).get(o.file)
        lines = _node_alert_lines(o.node, text) if text is not None and o.node is not None else None
        src = (source_of or {}).get(o.file)
        refs += collect_rules(o.doc, o.file, o.line, lines, o.where, src)
        if o.kind == "ConfigMap":
            refs += _configmap_rules(o, out, src)
    out += check_resilience(objs)
    out = apply_ignores(objs, out, report)
    report.rules += refs
    for ref in refs:
        report.count("alert_rules" if ref.is_alert else "recording_rules")
        if not ref.is_alert:
            continue
        ann = ref.rule.get("annotations") or {}
        if not ann.get("runbook_url"):
            out.append(Finding(ref.file, ref.line, Level.WARNING, "missing-runbook", ref.resource,
                               "alert has no runbook_url annotation"))
        adr = ann.get("adr")
        if adr and not re.match(r"https?://", str(adr)) and _missing(root, str(adr)):
            out.append(Finding(ref.file, ref.line, Level.WARNING, "unlinked-adr", ref.resource,
                               f"adr annotation points to missing file {adr}"))
    out += check_rule_details(refs, root, opts, scrape_jobs(objs, opts.extra_jobs), report, promql)
    return out


IGNORE_PREFIX = "ignore-check.sre-kit/"


def _ignores(o: Obj) -> dict[str, str]:
    ann = (o.doc.get("metadata") or {}).get("annotations") or {}
    if not isinstance(ann, dict):
        return {}
    return {str(k)[len(IGNORE_PREFIX):]: str(v).strip() for k, v in ann.items()
            if str(k).startswith(IGNORE_PREFIX) and str(v).strip()}


def _owner(resource: str) -> str:
    """``Kind/name`` of a finding's resource (drops ``[container]`` and a ``(ConfigMap...)`` suffix)."""
    return re.split(r"[\[ ]", resource, maxsplit=1)[0]


def apply_ignores(objs: list[Obj], findings: list[Finding], report: Report) -> list[Finding]:
    """Move findings excepted by an annotation on their object (with a reason) to ``report.ignored``.

    An annotation with an empty reason excepts nothing.
    """
    table = {(o.file, f"{o.kind}/{o.name}"): ig for o in objs if (ig := _ignores(o))}
    if not table:
        return findings
    kept = []
    for f in findings:
        reason = table.get((f.file, _owner(f.resource)), {}).get(f.rule)
        if reason:
            report.ignored.append({"finding": f, "reason": reason})
        else:
            kept.append(f)
    return kept


def list_files(target: Path, root: Path) -> tuple[list[Path], list[str]]:
    """Files to scan under ``target``, and why any were skipped. Never follows a link out of ``root``."""
    skipped: list[str] = []
    rroot = root.resolve()
    if target.is_file():
        return [target.resolve()], skipped
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.suffix not in {".yaml", ".yml", ".tf"} and name != "Kustomization":
                continue
            try:
                real = p.resolve()
                size = real.stat().st_size
            except OSError:
                continue
            if not real.is_relative_to(rroot):
                skipped.append(f"{_rel(p.absolute(), rroot)}: links outside the scanned folder")
                continue
            if size > MAX_FILE_BYTES:
                skipped.append(f"{_rel(real, rroot)}: larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
                continue
            out.append(real)
            if len(out) >= MAX_FILES:
                skipped.append(f"{_rel(target.resolve(), rroot) or '.'}: stopped after {MAX_FILES} files")
                return out, skipped
    return out, skipped


def scan_report(target: Path, *, repo_root: Path | None = None, opts: ScanOptions | None = None,
                promql: Any = None) -> Report:
    """Run every built-in check over a file or folder."""
    opts = opts or ScanOptions()
    root = (repo_root or (target if target.is_dir() else target.parent)).resolve()
    report = Report()
    files, skipped = list_files(target, root)
    for s in skipped:
        what, _, why = s.partition(": ")
        report.unknown("workload", what, f"{why}; not checked")
    patches = kustomize_patch_files(files)
    templates = helm_template_files(files)
    findings: list[Finding] = []
    objs: list[Obj] = []
    texts: dict[str, str] = {}
    sources: dict[str, Path] = {}
    for f in files:
        rel = _rel(f, root)
        if f in templates:
            continue
        if f.suffix == ".tf":
            report.count("terraform_files")
            findings += scan_terraform(f, root, report)
            continue
        report.count("yaml_files")
        try:
            text = f.read_text()
        except (OSError, UnicodeDecodeError) as exc:
            findings.append(Finding(rel, 1, Level.CRITICAL, "yaml-parse-error", rel, f"can't read: {type(exc).__name__}"))
            continue
        texts[rel], sources[rel] = text, f
        objs += load_yaml_text(text, rel, is_patch=f in patches, findings=findings)
    findings += check_objects(objs, root, opts, report, text_of=texts, promql=promql, source_of=sources)
    report.findings = dedupe(findings)
    return report


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[tuple[Any, ...], Finding] = {}
    for f in findings:
        seen.setdefault((f.file, f.line, f.rule, f.resource, f.message), f)
    return sorted(seen.values(), key=lambda x: (x.file, x.line, -x.level, x.rule, x.resource))


def scan_yaml(path: Path, root: Path, *, is_patch: bool = False) -> list[Finding]:
    """Scan one YAML file (multi-document aware) with the built-in checks."""
    rel = _rel(path, root)
    findings: list[Finding] = []
    text = path.read_text()
    objs = load_yaml_text(text, rel, is_patch=is_patch, findings=findings)
    findings += check_objects(objs, root, ScanOptions(), Report(), text_of={rel: text}, source_of={rel: path})
    return dedupe(findings)


def scan(target: Path, *, repo_root: Path | None = None) -> list[Finding]:
    """Scan a file or directory tree; findings sorted by file, line, severity."""
    return scan_report(target, repo_root=repo_root).findings


def exit_code(findings: list[Finding], fail_on: Level = Level.CRITICAL) -> int:
    """1 if any finding is at or above ``fail_on``, else 0."""
    return 1 if any(f.level >= fail_on for f in findings) else 0
