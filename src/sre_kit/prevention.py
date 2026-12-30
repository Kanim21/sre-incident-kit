"""Prevention: the engine behind ``sre-kit check`` and the Prevention dashboard.

:mod:`sre_kit.stages.s5_prevent` holds the built-in checks. This module adds what a whole
scan needs on top of them:

* rendering Kustomize and Helm, when those tools are installed (otherwise "Unknown");
* kube-linter, promtool and a Terraform scanner (tfsec, Trivy or Checkov), when installed,
  with their findings merged into the built-in ones;
* history (new against existing), suppressions with a reason and an expiry date;
* lessons (postmortem action items linked to the check that now prevents a repeat);
* risky change: what two Git versions change in timeouts, limits, secrets, ingress and
  migrations.

Nothing here writes to a scanned folder. External tools run without a shell, with a
timeout, with ``KUBECONFIG`` pointed at nothing (no cluster is ever contacted) and with
their caches in a temporary folder. Git runs read-only (``diff-tree`` and ``cat-file``)
with hooks and fsmonitor off.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from sre_kit import hcl
from sre_kit.stages import s5_prevent as s5
from sre_kit.stages.s5_prevent import Finding, Level, Report, ScanOptions

MAX_OUTPUT = 20 * 1024 * 1024
MAX_RENDERS = 50
TOOLS = ("kustomize", "helm", "kube-linter", "promtool", "tfsec", "trivy", "checkov")
TF_SCANNERS = ("tfsec", "trivy", "checkov")
#: environment variable that names a tool's binary explicitly
TOOL_ENV = {t: "SRE_KIT_" + t.upper().replace("-", "_") for t in TOOLS}


class PreventionError(ValueError):
    """A request the Prevention tool refuses (shown to the person, never a stack trace)."""


def utcnow() -> datetime:
    from sre_kit.store import utcnow as now

    return now()


# --- external tools ------------------------------------------------------------------------------

def tools_disabled() -> bool:
    return os.environ.get("SRE_KIT_SCAN_TOOLS", "").strip().lower() in {"off", "0", "false", "no"}


def find_tool(name: str) -> str | None:
    """Path of an installed tool, or None. ``SRE_KIT_<TOOL>`` names a binary; ``SRE_KIT_SCAN_TOOLS=off`` hides all."""
    if tools_disabled():
        return None
    explicit = os.environ.get(TOOL_ENV[name], "").strip()
    if explicit:
        p = Path(os.path.expanduser(explicit))
        return str(p) if p.is_file() and os.access(p, os.X_OK) else None
    return shutil.which(name)


@dataclass
class Tools:
    """Which external tools a scan may use, and what happened when it did."""

    enabled: bool = True
    timeout: int = 120
    paths: dict[str, str | None] = field(default_factory=dict)
    #: tool -> {"status": used | not installed | off | failed | not needed, "detail": str}
    status: dict[str, dict[str, str]] = field(default_factory=dict)
    _home: tempfile.TemporaryDirectory | None = field(default=None, repr=False)

    @classmethod
    def discover(cls, *, enabled: bool = True, timeout: int = 120) -> Tools:
        t = cls(enabled=enabled, timeout=timeout)
        for name in TOOLS:
            t.paths[name] = find_tool(name) if enabled else None
            if not enabled:
                t.status[name] = {"status": "off", "detail": "external tools are turned off"}
            elif tools_disabled():
                t.status[name] = {"status": "off", "detail": "SRE_KIT_SCAN_TOOLS=off"}
            elif t.paths[name] is None:
                t.status[name] = {"status": "not installed", "detail": f"{name} was not found on PATH"}
            else:
                t.status[name] = {"status": "not needed", "detail": "nothing for it to check"}
        return t

    def why_missing(self, name: str) -> str:
        st = self.status.get(name, {})
        if st.get("status") == "off":
            return f"{name} is turned off ({st.get('detail')})"
        return f"{name} is not installed"

    def used(self, name: str, detail: str = "") -> None:
        if self.status.get(name, {}).get("status") != "failed":
            self.status[name] = {"status": "used", "detail": detail or "ran"}

    def failed(self, name: str, detail: str) -> None:
        self.status[name] = {"status": "failed", "detail": detail[:300]}

    def env(self) -> dict[str, str]:
        if self._home is None:
            self._home = tempfile.TemporaryDirectory(prefix="sre-kit-tools-")
        home = self._home.name
        return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "LANG": "C.UTF-8",
                "KUBECONFIG": os.devnull, "HELM_CACHE_HOME": f"{home}/helm-cache",
                "HELM_CONFIG_HOME": f"{home}/helm-config", "HELM_DATA_HOME": f"{home}/helm-data",
                "XDG_CACHE_HOME": f"{home}/cache", "XDG_CONFIG_HOME": f"{home}/config",
                "TRIVY_CACHE_DIR": f"{home}/trivy", "CHECKOV_RUN_SCA_PACKAGE_SCAN_V2": "false",
                "BC_SKIP_MAPPING": "TRUE", "GIT_TERMINAL_PROMPT": "0", "NO_COLOR": "1"}

    def run(self, name: str, args: list[str], *, cwd: Path) -> tuple[int, str, str]:
        """Run tool ``name`` (no shell). Raises PreventionError on a timeout or launch failure."""
        exe = self.paths.get(name)
        if not exe:
            raise PreventionError(self.why_missing(name))
        try:
            p = subprocess.run([exe, *args], cwd=str(cwd), env=self.env(), capture_output=True,
                               timeout=self.timeout, stdin=subprocess.DEVNULL, check=False)
        except subprocess.TimeoutExpired:
            raise PreventionError(f"{name} took longer than {self.timeout}s") from None
        except OSError as exc:
            raise PreventionError(f"{name} couldn't start: {type(exc).__name__}") from None
        out, err = p.stdout[:MAX_OUTPUT].decode("utf-8", "replace"), p.stderr[:65536].decode("utf-8", "replace")
        return p.returncode, out, err

    def close(self) -> None:
        if self._home is not None:
            self._home.cleanup()
            self._home = None


def _first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:240]
    return "no output"


# --- merging findings from several sources ----------------------------------------------------------

_CONTAINER = re.compile(r"\[([^\]]+)\]")


def _container_of(resource: str) -> str | None:
    m = _CONTAINER.search(resource)
    return m.group(1) if m else None


def _same(b: Finding, f: Finding, rules: set[str], any_file: bool) -> bool:
    cont = _container_of(f.resource)
    return ((any_file or b.file == f.file) and s5._owner(b.resource) == s5._owner(f.resource) and b.rule in rules
            and (cont is None or _container_of(b.resource) in (None, cont)))


def merge(base: list[Finding], extra: list[tuple[Finding, tuple[str, ...]]], source: str, *,
          any_file: bool = False, ignored: list[dict[str, Any]] | None = None) -> list[Finding]:
    """Add ``extra`` findings from ``source``. Each comes with the built-in rules it duplicates.

    A finding that duplicates a built-in one (same file, object, container and an equivalent
    rule) only adds ``source`` to that finding's sources; the rest are added as they are.
    ``any_file`` matches across files (rendered output has no file of its own). A duplicate of
    a finding an annotation excepted (``ignored``) is excepted too, with the same reason.
    """
    out = list(base)
    for f, same_as in extra:
        rules = set(same_as) | {f.rule}
        hit = next((i for i, b in enumerate(out) if _same(b, f, rules, any_file)), None)
        if hit is not None:
            b = out[hit]
            if source not in b.sources:
                out[hit] = replace(b, sources=(*b.sources, source))
            continue
        ig = next((x for x in ignored or [] if _same(x["finding"], f, rules, any_file)), None)
        if ig is not None:
            if source not in ig["finding"].sources:
                ig["finding"] = replace(ig["finding"], sources=(*ig["finding"].sources, source))
            continue
        out.append(f)
    return out


# --- kube-linter ------------------------------------------------------------------------------------

#: kube-linter check -> built-in rules it duplicates
KUBE_LINTER_SAME = {
    "latest-tag": ("mutable-image-tag",), "run-as-non-root": ("run-as-root",),
    "privileged-container": ("privileged-container",), "host-network": ("host-namespace",),
    "host-pid": ("host-namespace",), "host-ipc": ("host-namespace",), "no-readiness-probe": ("missing-readiness-probe",),
    "privilege-escalation-container": ("privilege-escalation",),
    "unset-cpu-requirements": ("missing-request", "missing-limit"),
    "unset-memory-requirements": ("missing-request", "missing-limit"),
    "sensitive-host-mounts": ("host-path",), "docker-sock": ("host-path",), "writable-host-mount": ("host-path",),
    "env-var-secret": ("plaintext-secret",), "access-to-secrets": ("broad-rbac",),
    "cluster-admin-role-binding": ("broad-rbac",), "wildcard-in-rules": ("broad-rbac",),
    "no-anti-affinity": ("no-spread",), "minimum-three-replicas": ("single-replica",),
    "no-rolling-update-strategy": ("unsafe-rollout",), "liveness-port": ("probe-unknown-port",),
    "readiness-port": ("probe-unknown-port",), "startup-port": ("probe-unknown-port",),
}
_KL_SECURITY = re.compile(r"priv|host|root|secret|rbac|admin|wildcard|net-raw|sysctl|proc-mount|ssh|docker-sock|"
                          r"service-account|access-to|scc|read-only")
_KL_RESILIENCE = re.compile(r"affinity|replica|pdb|rolling|hpa")


def kube_linter_findings(data: Any, root: Path, index: dict[tuple[str, str, str], int],
                         fallback_files: dict[str, str]) -> list[tuple[Finding, tuple[str, ...]]]:
    """Map kube-linter's JSON report to findings. Its text is untrusted and kept as text."""
    out: list[tuple[Finding, tuple[str, ...]]] = []
    for r in (data or {}).get("Reports") or []:
        try:
            check = str(r["Check"])
            obj = r["Object"]
            k8s = obj["K8sObject"]
            kind, name = str(k8s["GroupVersionKind"]["Kind"]), str(k8s["Name"])
            msg = str((r.get("Diagnostic") or {}).get("Message") or check)[:500]
            fix = str(r.get("Remediation") or "")[:500]
            path = Path(str((obj.get("Metadata") or {}).get("FilePath") or ""))
        except (KeyError, TypeError):
            continue
        if not re.fullmatch(r"[a-z0-9-]{1,80}", check):
            continue
        rel = s5._rel(path.resolve(), root) if path.is_absolute() else str(path)
        rel = fallback_files.get(f"{kind}/{name}", rel) if (rel, kind, name) not in index else rel
        line = index.get((rel, kind, name), 1)
        m = re.search(r'container "([^"]{1,253})"', msg)
        resource = f"{kind}/{name}" + (f"[{m.group(1)}]" if m else "")
        same = KUBE_LINTER_SAME.get(check, ())
        category = ("security" if _KL_SECURITY.search(check) else "resilience" if _KL_RESILIENCE.search(check)
                    else "workload")
        out.append((Finding(rel, line, Level.WARNING, f"kube-linter:{check}", resource, msg, fix=fix or
                            f"See kube-linter's {check} check.", category=category, sources=("kube-linter",)), same))
    return out


# --- promtool --------------------------------------------------------------------------------------

_PROMTOOL_LINE = re.compile(r'group "r(\d+)", rule \d+, "[^"]*": (.*)$')


def promtool_findings(tools: Tools, refs: list[s5.RuleRef]) -> list[tuple[Finding, tuple[str, ...]]]:
    """Check every collected rule with ``promtool check rules`` in one run (one group per rule)."""
    if not refs:
        return []
    groups = [{"name": f"r{i}", "rules": [{k: v for k, v in ref.rule.items()
                                            if k in ("alert", "record", "expr", "for", "labels", "annotations")}]}
              for i, ref in enumerate(refs)]
    with tempfile.TemporaryDirectory(prefix="sre-kit-promtool-") as tmp:
        path = Path(tmp) / "rules.yaml"
        path.write_text(yaml.safe_dump({"groups": groups}, sort_keys=False))
        rc, out, err = tools.run("promtool", ["check", "rules", "--lint=none", str(path)], cwd=Path(tmp))
    text = out + "\n" + err
    found: list[tuple[Finding, tuple[str, ...]]] = []
    for line in text.splitlines():
        m = _PROMTOOL_LINE.search(line)
        if not m or int(m.group(1)) >= len(refs):
            continue
        ref, reason = refs[int(m.group(1))], m.group(2).strip()[:400]
        rule = "invalid-promql" if "expression" in reason else "invalid-rule"
        found.append((Finding(ref.file, ref.line, Level.CRITICAL, rule, ref.resource, f"promtool: {reason}",
                              sources=("promtool",)), ("invalid-promql",)))
    if rc != 0 and not found:
        raise PreventionError(f"promtool failed: {_first_line(err or out)}")
    tools.used("promtool", f"checked {len(refs)} rules")
    return found


# --- Terraform scanners ----------------------------------------------------------------------------

_TF_MAP = [(re.compile(r"public.ingress|ingress.*(open|public|0\.0\.0\.0|unrestricted|world)|open.*(ingress|port)|"
                       r"unrestricted.*(ingress|access)|0\.0\.0\.0|::/0|from /0|public internet", re.I), "open-network-rule"),
           (re.compile(r"deletion.protection", re.I), "deletion-protection-off"),
           (re.compile(r"final.snapshot", re.I), "no-final-snapshot"),
           (re.compile(r"encrypt", re.I), "unencrypted-storage")]
_TF_LEVEL = {"CRITICAL": Level.CRITICAL, "HIGH": Level.CRITICAL, "MEDIUM": Level.WARNING, "LOW": Level.WARNING}


def _tf_rule(*texts: str) -> str | None:
    blob = " ".join(texts)
    return next((rule for rx, rule in _TF_MAP if rx.search(blob)), None)


def _tf_finding(tool: str, rid: str, title: str, fix: str, severity: str, file: str, line: int,
                resource: str) -> tuple[Finding, tuple[str, ...]]:
    rid = re.sub(r"[^A-Za-z0-9_.-]", "", rid)[:80] or "check"
    mapped = _tf_rule(rid, title)
    level = _TF_LEVEL.get(severity.upper(), Level.WARNING)
    f = Finding(file, max(1, line), level, f"{tool}:{rid}", resource[:200] or file, title[:500] or rid,
                fix=fix[:500] or f"See {tool}'s {rid} check.", category="terraform", sources=(tool,))
    return f, ((mapped,) if mapped else ())


def tf_scanner_findings(tool: str, data: Any, root: Path, base: Path) -> list[tuple[Finding, tuple[str, ...]]]:
    """Map tfsec, Trivy or Checkov JSON to findings (paths made relative to the scan root)."""

    def rel(p: str) -> str:
        path = Path(p)
        # Checkov writes "/main.tf" for a file relative to the folder it scanned
        if not path.is_absolute() or not path.resolve().is_relative_to(root):
            path = base / p.lstrip("/")
        return s5._rel(path.resolve(), root)

    out: list[tuple[Finding, tuple[str, ...]]] = []
    if tool == "tfsec":
        for r in (data or {}).get("results") or []:
            loc = r.get("location") or {}
            out.append(_tf_finding(tool, str(r.get("long_id") or r.get("rule_id") or ""),
                                   str(r.get("description") or r.get("rule_description") or ""),
                                   str(r.get("resolution") or ""), str(r.get("severity") or ""),
                                   rel(str(loc.get("filename") or "")), int(loc.get("start_line") or 1),
                                   str(r.get("resource") or "")))
    elif tool == "trivy":
        for res in (data or {}).get("Results") or []:
            target = str(res.get("Target") or "")
            for m in res.get("Misconfigurations") or []:
                if str(m.get("Status", "FAIL")).upper() != "FAIL":
                    continue
                cause = m.get("CauseMetadata") or {}
                out.append(_tf_finding(tool, str(m.get("ID") or m.get("AVDID") or ""), str(m.get("Title") or ""),
                                       str(m.get("Resolution") or ""), str(m.get("Severity") or ""), rel(target),
                                       int(cause.get("StartLine") or 1), str(cause.get("Resource") or "")))
    elif tool == "checkov":
        blocks = data if isinstance(data, list) else [data]
        for b in blocks:
            for r in ((b or {}).get("results") or {}).get("failed_checks") or []:
                lines = r.get("file_line_range") or [1]
                out.append(_tf_finding(tool, str(r.get("check_id") or ""), str(r.get("check_name") or ""),
                                       str(r.get("guideline") or ""), str(r.get("severity") or ""),
                                       rel(str(r.get("file_path") or "")), int(lines[0] or 1),
                                       str(r.get("resource") or "")))
    return out


def run_tf_scanner(tools: Tools, target: Path, root: Path) -> tuple[str | None, list[tuple[Finding, tuple[str, ...]]]]:
    """Run the first installed Terraform scanner. Returns (tool, findings); tool None if none is installed."""
    for tool in TF_SCANNERS:
        if not tools.paths.get(tool):
            continue
        cwd = target if target.is_dir() else target.parent
        args = {"tfsec": ["--format", "json", "--no-color", "--soft-fail", "."],
                "trivy": ["config", "--format", "json", "--quiet", "--skip-check-update", "--exit-code", "0", "."],
                "checkov": ["-d", ".", "-o", "json", "--framework", "terraform", "--quiet", "--compact",
                            "--skip-download", "--soft-fail"]}[tool]
        rc, out, err = tools.run(tool, args, cwd=cwd)
        try:
            data = json.loads(out) if out.strip() else {}
        except json.JSONDecodeError:
            raise PreventionError(f"{tool} returned no JSON (exit {rc}): {_first_line(err or out)}") from None
        tools.used(tool, "scanned Terraform")
        return tool, tf_scanner_findings(tool, data, root, cwd)
    return None, []


# --- rendering ------------------------------------------------------------------------------------

_REMOTE = re.compile(r"://|^git@|^github\.com/|^gitlab\.com/|^bitbucket\.org/|\?ref=|^oci:", re.I)


def _kustomization(path: Path) -> dict[str, Any] | None:
    """The kustomization, or None when it can't be read (then it is never rendered)."""
    try:
        doc = yaml.safe_load(path.read_text())
    except (yaml.YAMLError, OSError, UnicodeDecodeError):
        return None
    return doc if isinstance(doc, dict) else None


def render_roots(files: list[Path]) -> tuple[list[Path], dict[Path, str]]:
    """Kustomization folders to render (not referenced by another, not a Component) and refusals."""
    ks = {f.parent: _kustomization(f) for f in files if f.name in s5._KUSTOMIZATION_NAMES}
    referenced: set[Path] = set()
    remote: dict[Path, str] = {}
    for d, doc in ks.items():
        if doc is None:
            remote[d] = "(unreadable)"
            continue
        for key in ("resources", "bases", "components"):
            for ref in doc.get(key) or []:
                if not isinstance(ref, str):
                    continue
                if _REMOTE.search(ref):
                    remote[d] = ref
                    continue
                p = (d / ref).resolve()
                if p in ks:
                    referenced.add(p)

    def tainted(d: Path, seen: frozenset[Path] = frozenset()) -> str | None:
        if d in remote:
            return remote[d]
        doc = ks.get(d) or {}
        for key in ("resources", "bases", "components"):
            for ref in doc.get(key) or []:
                if isinstance(ref, str) and not _REMOTE.search(ref):
                    p = (d / ref).resolve()
                    if p in ks and p not in seen and (hit := tainted(p, seen | {d})):
                        return hit
        return None

    roots, refused = [], {}
    for d, doc in sorted(ks.items()):
        if d in referenced or (doc or {}).get("kind") == "Component":
            continue
        hit = tainted(d)
        if hit:
            refused[d] = hit
        else:
            roots.append(d)
    return roots, refused


def _rendered(text: str, label: str, root: Path, opts: ScanOptions, source: str,
              index: dict[tuple[str, str], tuple[str, int]]) -> list[tuple[Finding, tuple[str, ...]]]:
    """Check rendered YAML; findings map back to the source file of an object when the kit can tell."""
    findings: list[Finding] = []
    objs = s5.load_yaml_text(text, label, findings=findings)
    findings += s5.check_objects(objs, root, opts, Report())
    out = []
    for f in findings:
        file, line = index.get((s5._owner(f.resource), ""), (label, 1))
        out.append((replace(f, file=file, line=line, sources=(source,)), (f.rule,)))
    return out


def render_and_check(tools: Tools, files: list[Path], root: Path, opts: ScanOptions,
                     index: dict[tuple[str, str], tuple[str, int]],
                     report: Report) -> list[tuple[Finding, tuple[str, ...]]]:
    """Render Kustomize and Helm where installed; otherwise record "Unknown" (never a pass)."""
    roots, refused = render_roots(files)
    charts = sorted({f.parent for f in files if f.name == "Chart.yaml"})
    out: list[tuple[Finding, tuple[str, ...]]] = []
    for d, ref in refused.items():
        if ref == "(unreadable)":
            report.unknown("render", s5._rel(d, root) or ".", "the kustomization can't be parsed as YAML (or refers to "
                           "one that can't), so it was not rendered")
            continue
        report.unknown("render", s5._rel(d, root) or ".", f"refers to a remote resource ({ref[:120]}), which the kit "
                       "doesn't fetch; rendered output was not checked")
    for kind, dirs in (("kustomize", roots), ("helm", charts)):
        if not dirs:
            continue
        if not tools.paths.get(kind):
            for d in dirs:
                report.unknown("render", s5._rel(d, root) or ".",
                               f"{tools.why_missing(kind)}; rendered output was not checked")
            continue
        for n, d in enumerate(dirs):
            label = s5._rel(d, root) or "."
            if n >= MAX_RENDERS:
                report.unknown("render", label, f"more than {MAX_RENDERS} to render; the rest were not checked")
                break
            args = (["build", "."] if kind == "kustomize"
                    else ["template", "sre-kit-check", ".", "--namespace", "default"])
            try:
                rc, text, err = tools.run(kind, args, cwd=d)
            except PreventionError as exc:
                tools.failed(kind, str(exc))
                report.unknown("render", label, f"{exc}; rendered output was not checked")
                continue
            if rc != 0:
                report.unknown("render", label, f"{kind} failed: {_first_line(err)}; rendered output was not checked")
                continue
            tools.used(kind, f"rendered {n + 1}")
            report.count("rendered")
            out += _rendered(text, f"{label}/{'kustomization.yaml' if kind == 'kustomize' else 'Chart.yaml'}",
                             root, opts, kind, index)
    return out


# --- one scan --------------------------------------------------------------------------------------

@dataclass
class TargetScan:
    """The result of scanning one folder."""

    target: str
    report: Report
    scan_id: int | None = None
    new: set[str] = field(default_factory=set)
    suppressed: list[dict[str, Any]] = field(default_factory=list)
    previous_at: str | None = None
    error: str | None = None

    @property
    def findings(self) -> list[Finding]:
        return self.report.findings


def _objects(target: Path, root: Path) -> tuple[list[Path], dict[tuple[str, str, str], int],
                                                dict[tuple[str, str], tuple[str, int]], dict[str, str]]:
    """Files, and where each object is: (file, kind, name) -> line, (Kind/name, '') -> (file, line)."""
    files, _ = s5.list_files(target, root)
    by_file: dict[tuple[str, str, str], int] = {}
    by_name: dict[tuple[str, str], tuple[str, int]] = {}
    first_file: dict[str, str] = {}
    templates = s5.helm_template_files(files)
    for f in files:
        if f.suffix == ".tf" or f in templates:
            continue
        try:
            objs = s5.load_yaml_text(f.read_text(), s5._rel(f, root), findings=[])
        except (OSError, UnicodeDecodeError):
            continue
        for o in objs:
            by_file[(o.file, o.kind, o.name)] = o.line
            by_name.setdefault((f"{o.kind}/{o.name}", ""), (o.file, o.line))
            first_file.setdefault(f"{o.kind}/{o.name}", o.file)
    return files, by_file, by_name, first_file


def scan_target(target: Path, *, opts: ScanOptions, tools: Tools, repo_root: Path | None = None) -> Report:
    """Built-in checks plus rendering and external tools, merged and deduplicated."""
    root = (repo_root or (target if target.is_dir() else target.parent)).resolve()
    report = s5.scan_report(target, repo_root=root, opts=opts)
    findings = report.findings
    files, by_file, by_name, first_file = _objects(target, root)
    if any(f.name in s5._KUSTOMIZATION_NAMES or f.name == "Chart.yaml" for f in files):
        for f, same in render_and_check(tools, files, root, opts, by_name, report):
            findings = merge(findings, [(f, same)], f.sources[0], any_file=True, ignored=report.ignored)
    k8s = any(f.suffix in {".yaml", ".yml"} for f in files)
    if k8s and tools.paths.get("kube-linter"):
        try:
            rc, out, err = tools.run("kube-linter", ["lint", "--format", "json", str(target.resolve())], cwd=root)
            data = json.loads(out)
            findings = merge(findings, kube_linter_findings(data, root, by_file, first_file), "kube-linter",
                             ignored=report.ignored)
            tools.used("kube-linter", "linted manifests")
        except (PreventionError, json.JSONDecodeError) as exc:
            tools.failed("kube-linter", f"{type(exc).__name__}: {exc}")
            report.unknown("workload", "kube-linter", f"kube-linter ran but failed: {exc}")
    if report.rules:
        if tools.paths.get("promtool"):
            try:
                findings = merge(findings, promtool_findings(tools, report.rules), "promtool", ignored=report.ignored)
            except PreventionError as exc:
                tools.failed("promtool", str(exc))
                report.unknown("alerts", "promtool", f"{exc}; only the built-in PromQL check ran")
    if any(f.suffix == ".tf" for f in files):
        try:
            used, extra = run_tf_scanner(tools, target, root)
            if used:
                findings = merge(findings, extra, used, ignored=report.ignored)
        except PreventionError as exc:
            report.unknown("terraform", "Terraform scanner", f"{exc}; only the built-in Terraform checks ran")
    report.findings = sorted({(f.file, f.line, f.rule, f.resource, f.message): f for f in findings}.values(),
                             key=lambda x: (x.file, x.line, -x.level, x.rule, x.resource))
    return report


# --- configuration: which folders may be scanned ------------------------------------------------------

def allowed_paths(rt: Any) -> list[Path]:
    """The folders this runtime may scan. Demo mode scans only the kit's own demo fixtures."""
    from sre_kit.paths import fixtures_dir

    if rt.demo:
        return [(fixtures_dir() / "prevention_demo").resolve()]
    return [Path(os.path.expanduser(p)).resolve() for p in rt.config.scan.paths]


def inside(path: Path, allowed: list[Path]) -> bool:
    real = path.resolve()
    return any(real == a or real.is_relative_to(a) for a in allowed)


def options(cfg: Any) -> ScanOptions:
    return ScanOptions(service_label=cfg.scan.service_label, runbook_base_url=cfg.scan.runbook_base_url,
                       extra_jobs=tuple(cfg.scan.extra_jobs))


# --- suppressions and history ------------------------------------------------------------------------

MAX_SUPPRESS_DAYS = 365


def _ts(text: str | None) -> datetime | None:
    from sre_kit.store import parse_ts

    return parse_ts(text)


def suppression_view(store: Any, now: datetime | None = None) -> list[dict[str, Any]]:
    """Every suppression with its state: active, expired or revoked."""
    now = now or utcnow()
    out = []
    for s in store.suppressions():
        exp = _ts(s["expires_at"])
        st = "revoked" if s["revoked_at"] else "expired" if exp is not None and exp <= now else "active"
        out.append({"id": s["id"], "fingerprint": s["fingerprint"], "rule": s["rule_id"], "reason": s["reason"],
                    "expires_at": s["expires_at"], "created_by": s["created_by"], "created_at": s["created_at"],
                    "revoked_at": s["revoked_at"], "revoked_by": s["revoked_by"], "state": st})
    return out


def add_suppression(rt: Any, fingerprint: str, reason: str, expires: str, *, actor: str) -> int:
    """Suppress one current finding until a date. Needs a reason and a future expiry (at most a year)."""
    from datetime import date, timezone

    reason = reason.strip()
    if len(reason) < 5:
        raise PreventionError("say why this finding is acceptable (at least a few words)")
    try:
        day = date.fromisoformat(expires.strip())
    except ValueError:
        raise PreventionError("the expiry must be a date like 2027-03-31") from None
    until = datetime(day.year, day.month, day.day, 23, 59, 59, tzinfo=timezone.utc)
    now = utcnow()
    if until <= now:
        raise PreventionError("the expiry must be in the future")
    if until > now + timedelta(days=MAX_SUPPRESS_DAYS):
        raise PreventionError(f"a suppression can last at most {MAX_SUPPRESS_DAYS} days; renew it when it expires")
    rule = fingerprint.split(":", 1)[0]
    if not re.fullmatch(r"[a-z0-9:_.-]{1,120}", rule):
        raise PreventionError("that isn't a finding fingerprint")
    sid = rt.store.add_suppression(fingerprint, rule, reason, until, created_by=actor)
    rt.store.audit("prevention.suppress", "ok", actor=actor, fingerprint=fingerprint, expires_at=until.isoformat(),
                   suppression=sid)
    return sid


def apply_suppressions(findings: list[Finding], active: dict[str, dict[str, Any]]) -> tuple[list[Finding],
                                                                                                 list[dict[str, Any]]]:
    kept, hidden = [], []
    for f in findings:
        s = active.get(f.fingerprint)
        if s:
            hidden.append({"finding": f.as_dict(), "suppression": s})
        else:
            kept.append(f)
    return kept, hidden


def _active(store: Any) -> dict[str, dict[str, Any]]:
    return {s["fingerprint"]: s for s in suppression_view(store) if s["state"] == "active"}


def scan_all(rt: Any, *, tools: Tools | None = None, record: bool = True) -> dict[str, Any]:
    """Scan every allowed folder, compare with the previous scan of each, and apply suppressions."""
    cfg = rt.config
    targets = allowed_paths(rt)
    own = tools is None
    tools = tools or Tools.discover(enabled=cfg.scan.external_tools and not rt.demo,
                                    timeout=cfg.scan.tool_timeout_seconds)
    if rt.demo:
        for name in TOOLS:
            tools.status[name] = {"status": "off", "detail": "demo mode uses the built-in checks only"}
    active = _active(rt.store)
    results: list[TargetScan] = []
    try:
        for t in targets:
            key = str(t)
            if not t.exists():
                r = Report()
                r.unknown("workload", key, "the folder doesn't exist; nothing was checked")
                results.append(TargetScan(key, r, error="folder doesn't exist"))
                continue
            try:
                rep = scan_target(t, opts=options(cfg), tools=tools)
            except Exception as exc:  # noqa: BLE001 - one broken folder stays visible as Unknown
                r = Report()
                r.unknown("workload", key, f"the scan failed: {type(exc).__name__}: {exc}")
                results.append(TargetScan(key, r, error=f"{type(exc).__name__}: {exc}"))
                continue
            rep.findings, hidden = apply_suppressions(rep.findings, active)
            prev = rt.store.last_scan(key)
            ts = TargetScan(key, rep, suppressed=hidden, previous_at=prev["ts"] if prev else None)
            before = {f.get("fingerprint") for f in prev["findings"]} if prev else set()
            muted = {s["fingerprint"] for s in rt.store.suppressions()}
            ts.new = {f.fingerprint for f in rep.findings if f.fingerprint not in before | muted} if prev else set()
            if record:
                ts.scan_id = rt.store.save_scan(key, [f.as_dict() for f in rep.findings],
                                                tools={k: v["status"] for k, v in tools.status.items()})
            results.append(ts)
    finally:
        if own:
            tools.close()
    return {"at": utcnow().isoformat(), "targets": results, "tools": dict(tools.status)}


def history(store: Any, targets: list[str], limit: int = 30) -> list[dict[str, Any]]:
    """Scans of the allowed folders, newest first: totals, and how many findings were new."""
    rows = [s for s in store.scans(limit=500) if s["target"] in targets][:limit]
    #: a suppressed finding isn't fixed, and one whose suppression ended isn't new
    muted = {s["fingerprint"] for s in store.suppressions()}
    out = []
    for s in rows:
        prev = store.last_scan(s["target"], before_id=s["id"])
        before = {f.get("fingerprint") for f in prev["findings"]} if prev else None
        fps = {f.get("fingerprint") for f in s["findings"]}
        out.append({"id": s["id"], "ts": s["ts"], "target": s["target"], "total": len(s["findings"]),
                    "critical": s["counts"].get("critical", 0), "warning": s["counts"].get("warning", 0),
                    "new": None if before is None else len(fps - before - muted),
                    "fixed": None if before is None else len(before - fps - muted), "tools": s["tools"]})
    return out


# --- lessons --------------------------------------------------------------------------------------

CHANGE_KINDS = {"timeout": "Timeout changed", "limits": "Resource limit or request changed",
                "secret": "Secret changed", "ingress": "Ingress or exposure changed", "migration": "Migration changed"}
#: words in an action item -> checks that would catch a repeat
LESSON_WORDS: list[tuple[re.Pattern[str], tuple[str, ...]]] = [
    (re.compile(r"timeout|time out|deadline", re.I), ("zero-timeout", "change:timeout")),
    (re.compile(r"\blimits?\b|memory|\boom|cpu|request", re.I), ("missing-limit", "limit-below-request",
                                                                  "missing-request", "change:limits")),
    (re.compile(r"probe|readiness|liveness|health ?check|startup", re.I),
     ("missing-readiness-probe", "liveness-same-as-readiness", "liveness-kills-slow-start")),
    (re.compile(r"replica|single point|\bpdb\b|disruption|drain|spread|anti-?affinity", re.I),
     ("single-replica", "no-pdb", "no-spread")),
    (re.compile(r"rollout|rolling|canary|surge", re.I), ("unsafe-rollout",)),
    (re.compile(r"runbook|playbook", re.I), ("missing-runbook", "missing-runbook-file")),
    (re.compile(r"alert|promql|query|scrape|slo|burn", re.I), ("invalid-promql", "unscraped-job",
                                                              "missing-service-label")),
    (re.compile(r"secret|password|credential|token|api key", re.I), ("plaintext-secret", "change:secret")),
    (re.compile(r"privileg|\broot\b|security context|capabilit|host ?network|hostpath", re.I),
     ("privileged-container", "run-as-root", "host-namespace", "host-path")),
    (re.compile(r"rbac|role|permission", re.I), ("broad-rbac",)),
    (re.compile(r"image|\btag\b|digest|latest", re.I), ("mutable-image-tag",)),
    (re.compile(r"ingress|firewall|security group|0\.0\.0\.0|exposed|public", re.I),
     ("open-network-rule", "change:ingress")),
    (re.compile(r"snapshot|backup", re.I), ("no-final-snapshot",)),
    (re.compile(r"deletion|deleted|drop", re.I), ("deletion-protection-off",)),
    (re.compile(r"encrypt", re.I), ("unencrypted-storage",)),
    (re.compile(r"migrat|schema", re.I), ("change:migration",)),
]


def link_targets() -> dict[str, str]:
    """Every check an action item can be linked to: rule id -> title."""
    out = {r.id: f"{s5.CATEGORIES[r.category]}: {r.title}" for r in s5.RULES.values()}
    out.update({f"change:{k}": f"Risky change: {v}" for k, v in CHANGE_KINDS.items()})
    return out


def suggest(title: str) -> list[str]:
    seen: list[str] = []
    for rx, rules in LESSON_WORDS:
        if rx.search(title):
            seen += [r for r in rules if r not in seen]
    return seen[:6]


def lessons(rt: Any, findings: list[Finding] | None = None) -> dict[str, Any]:
    """Each postmortem action item, the check linked to it, and how often that check fires now."""
    from sre_kit import learning as lr

    links = rt.store.lesson_links()
    titles = link_targets()
    counts: dict[str, int] = {}
    for f in findings or []:
        counts[f.rule] = counts.get(f.rule, 0) + 1
    docs = {d["key"]: d for d in _safe_docs(rt, lr)}
    items = []
    for a in rt.store.action_items():
        link = links.get(int(a["id"]))
        rule = link["rule"] if link and link["rule"] else None
        items.append({"id": a["id"], "doc": a["doc_key"], "doc_title": (docs.get(a["doc_key"]) or {}).get("title")
                      or a["doc_key"], "title": a["title"], "status": a["status"], "owner": a["owner"],
                      "rule": rule, "rule_title": titles.get(rule or "", rule),
                      "linked_by": link["actor"] if link else None, "linked_at": link["at"] if link else None,
                      "firing_now": counts.get(rule or "", 0) if rule and not rule.startswith("change:") else None,
                      "suggestions": [{"rule": r, "title": titles[r]} for r in suggest(a["title"]) if r in titles]})
    return {"items": items, "unlinked": [i for i in items if not i["rule"]],
            "targets": [{"rule": k, "title": v} for k, v in titles.items()]}


def _safe_docs(rt: Any, lr: Any) -> list[dict[str, Any]]:
    try:
        data = lr.docs(rt)
    except Exception:  # noqa: BLE001
        return []
    rows = [d for group in data.values() for d in group] if isinstance(data, dict) else []
    return [d for d in rows if isinstance(d, dict) and "key" in d]


def link_lesson(rt: Any, action_id: int, rule: str, *, actor: str) -> None:
    if rule and rule not in link_targets():
        raise PreventionError("unknown check; pick one from the list")
    try:
        rt.store.link_lesson(action_id, rule, actor=actor)
    except KeyError:
        raise PreventionError("unknown action item") from None
    rt.store.audit("prevention.lesson_link", "ok", actor=actor, action_item=action_id, rule=rule or None)


# --- risky change between two Git versions --------------------------------------------------------------

_REF = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._/~^-]{0,99}$")
_GIT_ENV = {"GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull, "LANG": "C"}
_GIT_SAFE = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never",
             "-c", "core.untrackedCache=false"]
MAX_CHANGED_FILES = 500
_TIMEOUT_KEY = re.compile(r"timeout|deadline|grace", re.I)
_MIGRATION = re.compile(r"migrat|flyway|liquibase|alembic|schema[-_]?change", re.I)
_INGRESS_KINDS = {"Ingress", "IngressRoute", "HTTPRoute", "GRPCRoute", "TCPRoute", "Gateway", "VirtualService",
                  "NetworkPolicy"}
_TF_INGRESS = re.compile(r"cidr|ingress|source_ranges|source_address|allowed|from_port|to_port|port_range", re.I)
_TF_LIMIT = re.compile(r"instance_class|instance_type|node_type|allocated_storage|memory|cpu|capacity|"
                       r"min_size|max_size|desired_size", re.I)


def _git(repo: Path, *args: str, timeout: int = 30) -> bytes:
    exe = shutil.which("git")
    if not exe:
        raise PreventionError("git is not installed")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.devnull, **_GIT_ENV}
    try:
        p = subprocess.run([exe, *_GIT_SAFE, "-C", str(repo), *args], capture_output=True, env=env,
                           timeout=timeout, stdin=subprocess.DEVNULL, check=False)
    except subprocess.TimeoutExpired:
        raise PreventionError("git took too long") from None
    if p.returncode != 0:
        raise PreventionError(f"git: {_first_line(p.stderr.decode('utf-8', 'replace'))}")
    return p.stdout[:MAX_OUTPUT]


def git_repos(rt: Any) -> list[Path]:
    """Allowed folders that are the top of a Git work tree."""
    return [p for p in _change_roots(rt) if (p / ".git").exists()]


def _change_roots(rt: Any) -> list[Path]:
    if rt.demo:
        return [demo_history_repo(rt)]
    return allowed_paths(rt)


def _resolve(repo: Path, ref: str) -> str:
    if not _REF.match(ref) or ".." in ref:
        raise PreventionError(f"not a Git revision the kit accepts: {ref[:40]!r}")
    return _git(repo, "rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}").decode().strip()


def _blob(repo: Path, rev: str, path: str) -> str | None:
    try:
        data = _git(repo, "cat-file", "blob", f"{rev}:{path}")
    except PreventionError:
        return None
    if len(data) > s5.MAX_FILE_BYTES:
        return None
    return data.decode("utf-8", "replace")


def _leaves(node: Any, path: tuple[Any, ...] = (), real: tuple[Any, ...] = ()) -> dict[tuple[Any, ...], tuple[Any, tuple[Any, ...]]]:
    """{display path: (value, real path)}. Lists of named items (containers, env, ports) are keyed by
    name, so reordering them isn't a change."""
    out: dict[tuple[Any, ...], tuple[Any, tuple[Any, ...]]] = {}
    if isinstance(node, dict):
        for k, v in node.items():
            out.update(_leaves(v, (*path, k), (*real, k)))
    elif isinstance(node, list):
        named = bool(node) and all(isinstance(x, dict) and "name" in x for x in node)
        for i, v in enumerate(node):
            out.update(_leaves(v, (*path, f"[{v['name']}]" if named else i), (*real, i)))
    else:
        out[path] = (node, real)
    return out


def _secretish(path: tuple[Any, ...], kind: str) -> bool:
    keys = [str(p) for p in path]
    if kind == "Secret" and keys and keys[0] in ("data", "stringData"):
        return True
    return any(s5._secret_name(k.strip("[]")) for k in keys[-3:])


def _yaml_kind(path: tuple[Any, ...], kind: str) -> str | None:
    keys = [str(p) for p in path]
    joined = ".".join(keys)
    if _secretish(path, kind):
        return "secret"
    if "resources.limits" in joined or "resources.requests" in joined:
        return "limits"
    if any(_TIMEOUT_KEY.search(k) for k in keys[-3:]):
        return "timeout"
    if kind in _INGRESS_KINDS and keys and keys[0] == "spec":
        return "ingress"
    if kind == "Service" and keys[:2] in (["spec", "type"], ["spec", "loadBalancerSourceRanges"]):
        return "ingress"
    if kind in ("Job", "CronJob") and _MIGRATION.search(joined):
        return "migration"
    return None


def _shown(value: Any, hidden: bool) -> str | None:
    if value is None:
        return None
    if hidden:
        return "(hidden)"
    text = json.dumps(value) if not isinstance(value, str) else value
    return text[:200]


def _yaml_changes(path: str, old: str | None, new: str | None) -> list[dict[str, Any]]:
    def objects(text: str | None) -> dict[str, s5.Obj]:
        if text is None:
            return {}
        return {f"{o.kind}/{o.namespace + '/' if o.namespace else ''}{o.name}": o
                for o in s5.load_yaml_text(text, path, findings=[])}

    a, b = objects(old), objects(new)
    out = []
    for key in sorted(set(a) | set(b)):
        oa, ob = a.get(key), b.get(key)
        kind = (ob or oa).kind  # type: ignore[union-attr]
        is_job_migration = kind in ("Job", "CronJob") and _MIGRATION.search(key)
        la, lb = _leaves(oa.doc) if oa else {}, _leaves(ob.doc) if ob else {}
        if is_job_migration and (oa is None or ob is None or
                                 {k: v[0] for k, v in la.items()} != {k: v[0] for k, v in lb.items()}):
            o = ob or oa
            out.append({"kind": "migration", "file": path, "line": o.line, "resource": key, "field": "",
                        "before": None, "after": None,
                        "reason": "migration job " + ("added" if oa is None else "removed" if ob is None else "changed")})
            continue
        for p in sorted(set(la) | set(lb), key=lambda x: [str(y) for y in x]):
            va, vb = la.get(p, (None, None)), lb.get(p, (None, None))
            if va[0] == vb[0] or p[:1] == ("status",):
                continue
            ck = _yaml_kind(p, kind)
            if ck is None:
                continue
            hidden = ck == "secret"
            line = ob.at(*vb[1]) if ob is not None and vb[1] is not None else (oa or ob).line  # type: ignore[union-attr]
            out.append({"kind": ck, "file": path, "line": line, "resource": key,
                        "field": ".".join(str(x) for x in p), "before": _shown(va[0], hidden),
                        "after": _shown(vb[0], hidden),
                        "reason": f"{CHANGE_KINDS[ck].lower()}" + (": value hidden" if hidden else "")})
    return out


def _hcl_changes(path: str, old: str | None, new: str | None) -> list[dict[str, Any]]:
    def resources(text: str | None) -> dict[str, tuple[hcl.Block, dict[str, tuple[Any, int]]]]:
        if text is None:
            return {}
        try:
            root = hcl.parse(text)
        except hcl.HCLError:
            return {}
        return {f"{b.labels[0]}.{b.labels[1]}": (b, hcl.flatten(b)) for b in root.blocks
                if b.type == "resource" and len(b.labels) >= 2}

    a, b = resources(old), resources(new)
    out = []
    for addr in sorted(set(a) | set(b)):
        fa, fb = (a.get(addr) or (None, {}))[1], (b.get(addr) or (None, {}))[1]
        for attr in sorted(set(fa) | set(fb)):
            va, vb = (fa.get(attr) or (None, 0))[0], (fb.get(attr) or (None, 0))[0]
            if va == vb:
                continue
            last = attr.split(".")[-1]
            ck = ("secret" if s5._secret_name(last) else "timeout" if _TIMEOUT_KEY.search(attr)
                  else "ingress" if _TF_INGRESS.search(attr) else "limits" if _TF_LIMIT.search(last) else None)
            if ck is None:
                continue
            line = (fb.get(attr) or fa.get(attr) or (None, 1))[1]
            hidden = ck == "secret"
            out.append({"kind": ck, "file": path, "line": line, "resource": addr, "field": attr,
                        "before": _shown(str(va) if va is not None else None, hidden),
                        "after": _shown(str(vb) if vb is not None else None, hidden),
                        "reason": CHANGE_KINDS[ck].lower() + (": value hidden" if hidden else "")})
    return out


def risky_changes(rt: Any, repo: str, base: str, head: str) -> dict[str, Any]:
    """What changed between two revisions of an allowed repository, read-only. Commit messages aren't read."""
    roots = _change_roots(rt)
    path = Path(os.path.expanduser(repo)).resolve()
    if not inside(path, roots):
        raise PreventionError("that folder isn't one the config allows scanning (scan.paths)")
    if not (path / ".git").exists():
        raise PreventionError("that folder isn't the top of a Git repository")
    a, b = _resolve(path, base), _resolve(path, head)
    raw = _git(path, "diff-tree", "-r", "--name-status", "-z", "--no-renames", a, b).split(b"\0")
    entries = [(raw[i].decode(), raw[i + 1].decode("utf-8", "replace")) for i in range(0, len(raw) - 1, 2)]
    changes: list[dict[str, Any]] = []
    skipped = 0
    for n, (status, fpath) in enumerate(entries):
        if n >= MAX_CHANGED_FILES:
            skipped = len(entries) - n
            break
        migration_file = bool(_MIGRATION.search(fpath)) or fpath.endswith(".sql")
        if migration_file:
            changes.append({"kind": "migration", "file": fpath, "line": 1, "resource": fpath, "field": "",
                            "before": None, "after": None,
                            "reason": {"A": "migration added", "D": "migration removed"}.get(status, "migration changed")})
        if not fpath.endswith((".yaml", ".yml", ".tf")):
            continue
        old = None if status == "A" else _blob(path, a, fpath)
        new = None if status == "D" else _blob(path, b, fpath)
        if fpath.endswith(".tf"):
            changes += _hcl_changes(fpath, old, new)
        else:
            changes += [c for c in _yaml_changes(fpath, old, new) if not (migration_file and c["kind"] == "migration")]
    counts: dict[str, int] = {}
    for c in changes:
        counts[c["kind"]] = counts.get(c["kind"], 0) + 1
    return {"repo": str(path), "base": base, "head": head, "base_sha": a[:12], "head_sha": b[:12],
            "files_changed": len(entries), "changes": changes, "counts": counts, "skipped_files": skipped}


def demo_history_repo(rt: Any) -> Path:
    """A small Git repository in the demo state folder, built from the kit's fixtures (two commits)."""
    from sre_kit.paths import fixtures_dir

    repo = (rt.state / "demo" / "prevention-history").resolve()
    if (repo / ".git").exists():
        return repo
    src = fixtures_dir() / "prevention_history"
    exe = shutil.which("git")
    if not exe:
        return repo
    tmp = Path(tempfile.mkdtemp(prefix=".prevention-history-", dir=repo.parent))
    env = {"PATH": os.environ.get("PATH", ""), "HOME": os.devnull, **_GIT_ENV,
           "GIT_AUTHOR_NAME": "sre-kit demo", "GIT_AUTHOR_EMAIL": "demo@localhost",
           "GIT_COMMITTER_NAME": "sre-kit demo", "GIT_COMMITTER_EMAIL": "demo@localhost",
           "GIT_AUTHOR_DATE": "2026-01-05T10:00:00Z", "GIT_COMMITTER_DATE": "2026-01-05T10:00:00Z"}

    def git(*args: str) -> None:
        subprocess.run([exe, *_GIT_SAFE, "-C", str(tmp), *args], env=env, check=True, capture_output=True,
                       timeout=30, stdin=subprocess.DEVNULL)

    git("init", "-q", "-b", "main")
    for version in ("v1", "v2"):
        for f in tmp.iterdir():
            if f.name != ".git":
                shutil.rmtree(f) if f.is_dir() else f.unlink()
        shutil.copytree(src / version, tmp, dirs_exist_ok=True)
        git("add", "-A")
        git("commit", "-q", "-m", f"demo {version}")
    try:
        tmp.rename(repo)
    except OSError:  # another process built it first
        shutil.rmtree(tmp, ignore_errors=True)
    return repo


# --- background scanner for the dashboard ----------------------------------------------------------------

class Scanner:
    """Runs scans one at a time in a background thread and keeps the latest result."""

    def __init__(self, rt: Any) -> None:
        self.rt = rt
        self.lock = threading.Lock()
        self.last: dict[str, Any] | None = None
        self.error: str | None = None
        self.running = False
        self.started_at: datetime | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> bool:
        """Start a scan unless one is running. True if a new one started."""
        with self.lock:
            if self.running:
                return False
            self.running, self.started_at = True, utcnow()
            self._thread = threading.Thread(target=self._run, name="prevention-scan", daemon=True)
            self._thread.start()
            return True

    def _run(self) -> None:
        try:
            result = scan_all(self.rt)
            with self.lock:
                self.last, self.error = result, None
        except Exception as exc:  # noqa: BLE001 - shown as Unknown with the reason
            with self.lock:
                self.error = f"{type(exc).__name__}: {exc}"
        finally:
            with self.lock:
                self.running = False

    def wait(self, timeout: float = 120) -> None:
        t = self._thread
        if t is not None:
            t.join(timeout)

    def stop(self) -> None:
        self.wait(5)
