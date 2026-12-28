"""Stage 5 - Prevent: pre-merge / CI guardrail checker.

Scans a directory for:

* Kubernetes workloads (Deployment, StatefulSet, DaemonSet, Job, CronJob, Pod,
  ReplicaSet, Argo Rollout): missing CPU/memory requests or limits, ``:latest`` or
  untagged images, missing readiness probes.
* Any YAML: ``*timeout*: 0`` values (e.g. ingress annotations, probe timeouts).
* Terraform (``*.tf``): ``*timeout* = 0``.

Files that a ``kustomization.yaml`` lists as patches (``patches[].path``,
``patchesStrategicMerge``, ``patchesJson6902[].path``) hold partial objects, so the
whole-workload checks skip them; the timeout and alert checks still apply. Check the
output of ``kustomize build`` to cover what a patch adds.
* Prometheus alert rules (plain rule files or PrometheusRule CRDs): alerts without a
  ``runbook_url`` and ``adr`` annotations pointing at files that do not exist.

Exit status is non-zero when any finding meets ``fail_on`` severity, so it can gate a
GitHub Actions job directly.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Any

import yaml

WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod", "ReplicaSet", "Rollout"}
SERVING_KINDS = {"Deployment", "StatefulSet", "Rollout"}  # readiness probe is critical for these
_ZERO = {0, "0", "0s", "0ms", 0.0}
_TF_TIMEOUT_ZERO = re.compile(r'^\s*(\w*timeout\w*)\s*=\s*"?0(s|ms)?"?\s*(#.*)?$', re.IGNORECASE)


class Level(IntEnum):
    """Finding severity (ordered)."""

    INFO = 0
    WARNING = 1
    CRITICAL = 2


@dataclass(frozen=True)
class Finding:
    """One guardrail violation."""

    file: str
    line: int
    level: Level
    rule: str
    resource: str
    message: str

    def github(self) -> str:
        """Render as a GitHub Actions workflow command (annotation)."""
        cmd = {Level.CRITICAL: "error", Level.WARNING: "warning", Level.INFO: "notice"}[self.level]
        return f"::{cmd} file={self.file},line={self.line},title={self.rule}::{self.resource}: {self.message}"


def _pod_spec(doc: dict[str, Any]) -> dict[str, Any] | None:
    kind, spec = doc.get("kind"), doc.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        return ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template", {}).get("spec")
    return (spec.get("template") or {}).get("spec")


def _image_tag_problem(image: str) -> str | None:
    if "@sha256:" in image:
        return None
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return f"image '{image}' has no tag (implicitly :latest)"
    if last.endswith(":latest"):
        return f"image '{image}' uses the mutable :latest tag"
    return None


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


def _rule_groups(doc: dict[str, Any]) -> list[dict[str, Any]]:
    if doc.get("kind") == "PrometheusRule":
        return (doc.get("spec") or {}).get("groups") or []
    groups = doc.get("groups")
    return groups if isinstance(groups, list) else []


_ALERT_LINE = re.compile(r"^\s*(?:-\s*)?alert:\s*['\"]?([^'\"\s#]+)")


def _alert_lines(text: str, first_line: int) -> dict[str, int]:
    """Line number of each ``alert: <name>`` in ``text`` (first occurrence), offset by ``first_line``."""
    lines: dict[str, int] = {}
    for n, row in enumerate(text.splitlines()):
        m = _ALERT_LINE.match(row)
        if m:
            lines.setdefault(m.group(1), first_line + n)
    return lines


def check_alert_rules(doc: dict[str, Any], file: str, line: int, root: Path,
                      alert_lines: dict[str, int] | None = None, where: str = "") -> list[Finding]:
    """Alert rules need a runbook; ``adr`` annotations must point at an existing file."""
    out: list[Finding] = []
    for group in _rule_groups(doc):
        if not isinstance(group, dict):
            continue
        for rule in group.get("rules") or []:
            if not isinstance(rule, dict) or "alert" not in rule:
                continue
            res = f"alert/{rule['alert']}{where}"
            line = (alert_lines or {}).get(str(rule["alert"]), line)
            ann = rule.get("annotations") or {}
            if not ann.get("runbook_url"):
                out.append(Finding(file, line, Level.WARNING, "missing-runbook", res, "alert has no runbook_url annotation"))
            adr = ann.get("adr")
            if adr and not re.match(r"https?://", adr) and not (root / adr).is_file():
                out.append(Finding(file, line, Level.WARNING, "unlinked-adr", res, f"adr annotation points to missing file {adr}"))
    return out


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


def scan_yaml(path: Path, root: Path, *, is_patch: bool = False) -> list[Finding]:
    """Scan one YAML file (multi-document aware). ``is_patch``: a kustomize patch,
    which holds partial objects, so whole-workload checks are skipped."""
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    text = path.read_text()
    try:
        nodes = list(yaml.compose_all(text))
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        return [Finding(rel, (mark.line + 1) if mark else 1, Level.CRITICAL, "yaml-parse-error", rel, str(exc).splitlines()[0])]
    out: list[Finding] = []
    for node in nodes:
        if node is None:
            continue
        line = node.start_mark.line + 1
        doc = yaml.safe_load(yaml.serialize(node))
        if not isinstance(doc, dict):
            continue
        resource = f"{doc.get('kind', 'doc')}/{(doc.get('metadata') or {}).get('name', '?')}"
        if doc.get("kind") in WORKLOAD_KINDS and not is_patch:
            out += check_workload(doc, rel, line)
        out += check_zero_timeouts(doc, rel, line, resource)
        out += check_alert_rules(doc, rel, line, root, _node_alert_lines(node, text))
        if doc.get("kind") == "ConfigMap":
            out += _scan_configmap(node, doc, rel, root)
    return out


def _node_alert_lines(node: yaml.Node, text: str) -> dict[str, int]:
    """Alert lines inside one YAML document of ``text``."""
    lines = text.splitlines()
    start, end = node.start_mark.line, node.end_mark.line
    return _alert_lines("\n".join(lines[start:end + 1]), start + 1)


def _scan_configmap(node: yaml.Node, doc: dict[str, Any], file: str, root: Path) -> list[Finding]:
    """Scan Prometheus rule files embedded as YAML strings in a ConfigMap's ``data``."""
    out: list[Finding] = []
    data = doc.get("data") or {}
    if not isinstance(data, dict) or not isinstance(node, yaml.MappingNode):
        return out
    value_lines: dict[str, int] = {}
    for key_node, value_node in node.value:
        if getattr(key_node, "value", None) == "data" and isinstance(value_node, yaml.MappingNode):
            for k, v in value_node.value:
                # block scalars ("|") start on the next line
                value_lines[str(k.value)] = v.start_mark.line + (2 if getattr(v, "style", None) in ("|", ">") else 1)
    name = (doc.get("metadata") or {}).get("name", "?")
    for key, text in data.items():
        if not isinstance(text, str) or not str(key).endswith((".yml", ".yaml", ".rules")):
            continue
        first = value_lines.get(str(key), 1)
        try:
            embedded = list(yaml.safe_load_all(text))
        except yaml.YAMLError as exc:
            mark = getattr(exc, "problem_mark", None)
            out.append(Finding(file, first + (mark.line if mark else 0), Level.CRITICAL, "yaml-parse-error",
                               f"ConfigMap/{name}[{key}]", "embedded YAML: " + str(exc).splitlines()[0]))
            continue
        for sub in embedded:
            if isinstance(sub, dict):
                out += check_alert_rules(sub, file, first, root, _alert_lines(text, first), f" (ConfigMap/{name}[{key}])")
    return out


def scan_terraform(path: Path, root: Path) -> list[Finding]:
    """Flag ``*timeout* = 0`` assignments in a Terraform file."""
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    return [
        Finding(rel, n, Level.CRITICAL, "zero-timeout", rel, f"{m.group(1)} = 0 (disabled timeout)")
        for n, text in enumerate(path.read_text().splitlines(), start=1)
        if (m := _TF_TIMEOUT_ZERO.match(text))
    ]


def scan(target: Path, *, repo_root: Path | None = None) -> list[Finding]:
    """Scan a file or directory tree; findings sorted by file, line, severity."""
    root = (repo_root or (target if target.is_dir() else target.parent)).resolve()
    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
    patches = kustomize_patch_files([f.resolve() for f in files])
    out: list[Finding] = []
    for f in files:
        f = f.resolve()
        if f.suffix in {".yaml", ".yml"}:
            out += scan_yaml(f, root, is_patch=f in patches)
        elif f.suffix == ".tf":
            out += scan_terraform(f, root)
    return sorted(out, key=lambda x: (x.file, x.line, -x.level, x.rule, x.resource))


def exit_code(findings: list[Finding], fail_on: Level = Level.CRITICAL) -> int:
    """1 if any finding is at or above ``fail_on``, else 0."""
    return 1 if any(f.level >= fail_on for f in findings) else 0
