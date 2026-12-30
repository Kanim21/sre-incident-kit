"""The Prevention tool (Phase 8): built-in checks for workloads, resilience, security,
Terraform (a real HCL parser) and alert rules; rendering and external tools (fakes here,
unless SRE_KIT_PROMTOOL names a real promtool); risky changes between two Git versions;
postmortem lessons linked to checks; history and suppressions; `sre-kit check` for CI;
and the dashboard. Scans are read-only: no test may see a scanned file change."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import subprocess
import time
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from sre_kit import hcl, promql
from sre_kit import prevention as pv
from sre_kit.cli import app as cli
from sre_kit.dashboards import APPS, build_app
from sre_kit.models import utcnow
from sre_kit.paths import fixtures_dir
from sre_kit.runtime import Runtime
from sre_kit.stages import s5_prevent as s5
from tests.test_dashboards import BASE, Session

DEMO = fixtures_dir() / "prevention_demo"


def _scan(tmp_path: Path, files: dict[str, str], **opts) -> s5.Report:  # noqa: ANN003
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return pv.scan_target(tmp_path, opts=s5.ScanOptions(**opts), tools=pv.Tools.discover(enabled=False))


def _rules(report: s5.Report) -> set[str]:
    return {f.rule for f in report.findings}


def _tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file() and ".git" not in p.parts:
            h.update(str(p.relative_to(root)).encode() + b"\0" + p.read_bytes())
    return h.hexdigest()


POD = """
apiVersion: apps/v1
kind: Deployment
metadata: {{name: {name}, namespace: shop}}
spec:
  replicas: {replicas}
  selector: {{matchLabels: {{app: {name}}}}}
  template:
    metadata: {{labels: {{app: {name}}}}}
    spec:
{pod}
      containers:
        - name: {name}
          image: registry.example/{name}@sha256:{digest}
{container}
"""
DIGEST = "a" * 64


def deployment(name: str = "web", replicas: int = 3, pod: str = "", container: str = "") -> str:
    return POD.format(name=name, replicas=replicas, pod=pod or "      securityContext: {runAsNonRoot: true}",
                      container=container, digest=DIGEST)


# --- the report that started this phase --------------------------------------------------------------

def test_privileged_host_network_and_plaintext_password_are_found(tmp_path: Path) -> None:
    c = """          securityContext: {privileged: true}
          env:
            - {name: DB_PASSWORD, value: hunter2hunter2}
"""
    r = _scan(tmp_path, {"app.yaml": deployment(pod="      hostNetwork: true", container=c)})
    by = {f.rule: f for f in r.findings}
    assert {"privileged-container", "host-namespace", "plaintext-secret"} <= set(by)
    assert by["privileged-container"].level is s5.Level.CRITICAL
    assert "hunter2" not in json.dumps([f.as_dict() for f in r.findings])
    assert by["plaintext-secret"].line == 17  # the env entry, not the top of the file


def test_terraform_open_to_the_world_is_found(tmp_path: Path) -> None:
    tf = '''resource "aws_security_group_rule" "db" {
  type        = "ingress"
  from_port   = 5432
  to_port     = 5432
  protocol    = "tcp"
  cidr_blocks = [
    "10.0.0.0/8",
    "0.0.0.0/0",
  ]
}
'''
    r = _scan(tmp_path, {"net.tf": tf})
    f = next(f for f in r.findings if f.rule == "open-network-rule")
    assert (f.file, f.resource, f.level) == ("net.tf", "aws_security_group_rule.db", s5.Level.CRITICAL)
    assert f.line in (6, 8)


# --- each tile's checks --------------------------------------------------------------------------

def test_workload_probe_mistakes_and_limits_below_requests(tmp_path: Path) -> None:
    c = """          ports: [{name: http, containerPort: 8080}]
          resources:
            requests: {cpu: 500m, memory: 256Mi}
            limits: {cpu: 250m, memory: 128Mi}
          readinessProbe: {httpGet: {path: /ready, port: http}, periodSeconds: 5, failureThreshold: 2}
          livenessProbe: {httpGet: {path: /ready, port: http}, periodSeconds: 5, failureThreshold: 2}
"""
    rules = _rules(_scan(tmp_path / "a", {"a.yaml": deployment(container=c)}))
    assert {"limit-below-request", "liveness-same-as-readiness", "liveness-kills-slow-start"} <= rules
    c2 = """          resources: {requests: {cpu: 100m, memory: 64Mi}, limits: {memory: 64Mi}}
          readinessProbe: {httpGet: {path: /ready, port: web}, timeoutSeconds: 20, periodSeconds: 5}
          startupProbe: {httpGet: {path: /ready, port: 8080}}
"""
    rules = _rules(_scan(tmp_path / "b", {"b.yaml": deployment(container=c2)}))
    assert {"startup-probe-without-liveness", "probe-timeout-over-period", "probe-unknown-port"} <= rules


def test_resilience_checks(tmp_path: Path) -> None:
    one = _rules(_scan(tmp_path / "one", {"a.yaml": deployment(replicas=1)}))
    assert "single-replica" in one
    many = _rules(_scan(tmp_path / "many", {"a.yaml": deployment(replicas=3)}))
    assert {"no-pdb", "no-spread"} <= many
    rollout = deployment(replicas=2).replace("  replicas: 2\n", "  replicas: 2\n  strategy: {type: RollingUpdate, "
                                             "rollingUpdate: {maxUnavailable: 100%, maxSurge: 0}}\n")
    r = _scan(tmp_path / "ro", {"a.yaml": rollout})
    assert any(f.rule == "unsafe-rollout" and f.level is s5.Level.CRITICAL for f in r.findings)
    spread = deployment(pod="""      securityContext: {runAsNonRoot: true}
      topologySpreadConstraints:
        - {maxSkew: 1, topologyKey: kubernetes.io/hostname, whenUnsatisfiable: DoNotSchedule,
           labelSelector: {matchLabels: {app: web}}}""")
    pdb = "---\napiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata: {name: web, namespace: shop}\n" \
          "spec: {minAvailable: 1, selector: {matchLabels: {app: web}}}\n"
    ok = _rules(_scan(tmp_path / "ok", {"a.yaml": spread + pdb}))
    assert not ok & {"no-pdb", "no-spread", "single-replica", "unsafe-rollout"}


def test_security_checks(tmp_path: Path) -> None:
    pod = """      hostPID: true
      volumes: [{name: docker, hostPath: {path: /var/run/docker.sock}}]"""
    c = """          securityContext: {runAsUser: 0, allowPrivilegeEscalation: true, capabilities: {add: [SYS_ADMIN]}}
          ports: [{containerPort: 80, hostPort: 80}]
"""
    rbac = """---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: everything}
rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: admin-for-ci}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: ci, namespace: ci}]
"""
    secret = """---
apiVersion: v1
kind: Secret
metadata: {name: db, namespace: shop}
stringData: {password: s3cr3t-value}
"""
    r = _scan(tmp_path, {"a.yaml": deployment(pod=pod, container=c) + rbac + secret})
    assert {"host-namespace", "host-path", "run-as-root", "privilege-escalation", "dangerous-capability",
            "host-port", "broad-rbac", "plaintext-secret"} <= _rules(r)
    assert sum(f.rule == "broad-rbac" for f in r.findings) >= 2
    assert "s3cr3t" not in json.dumps([f.as_dict() for f in r.findings])


def test_terraform_storage_checks_and_hcl_parsing(tmp_path: Path) -> None:
    tf = '''# a comment with a { brace
locals {
  note = <<-EOT
    resource "fake" "inside_a_heredoc" { storage_encrypted = false }
  EOT
}

resource "aws_db_instance" "orders" {
  engine              = "postgres"
  deletion_protection = false
  skip_final_snapshot = true
  tags = { name = "orders /* not a comment */" }
}

resource "aws_s3_bucket" "logs" {
  bucket = "logs-${var.env}"
}

resource "aws_ebs_volume" "data" {
  encrypted = false
}
'''
    r = _scan(tmp_path, {"main.tf": tf})
    by: dict[str, list[s5.Finding]] = {}
    for f in r.findings:
        by.setdefault(f.rule, []).append(f)
    assert by["deletion-protection-off"][0].line == 10
    assert by["no-final-snapshot"][0].line == 11
    assert {f.resource for f in by["unencrypted-storage"]} >= {"aws_db_instance.orders", "aws_ebs_volume.data"}
    assert not any("inside_a_heredoc" in f.resource for f in r.findings)
    # the parser, directly
    root = hcl.parse(tf)
    db = next(b for b in root.blocks if b.labels == ["aws_db_instance", "orders"])
    assert (db.line, db.get("deletion_protection"), db.line_of("skip_final_snapshot")) == (8, False, 11)
    assert db.get("tags") == {"name": "orders /* not a comment */"}
    bucket = next(b for b in root.blocks if b.type == "resource" and b.labels[1] == "logs")
    assert isinstance(bucket.get("bucket"), hcl.Expr)


def test_broken_hcl_is_a_finding_not_a_pass(tmp_path: Path) -> None:
    r = _scan(tmp_path, {"bad.tf": 'resource "aws_db_instance" "x" {\n  deletion_protection = \n'})
    f = next(f for f in r.findings if f.rule == "hcl-parse-error")
    assert f.level is s5.Level.CRITICAL and f.line >= 1


ALERTS = """groups:
  - name: shop
    rules:
      - alert: Good
        expr: sum(rate(http_requests_total{job="checkout",code=~"5.."}[5m])) > 1
        labels: {severity: page, service: checkout}
        annotations: {runbook_url: "https://runbooks.example/runbooks/good.md"}
      - alert: Typo
        expr: up{job="chekout"} == 0
        labels: {severity: page, service: checkout}
        annotations: {runbook_url: "https://runbooks.example/runbooks/missing.md"}
      - alert: Bare
        expr: up{job="checkout"} == 0
      - alert: Broken
        expr: sum(rate(x[5m]) by (job)
        labels: {service: checkout}
        annotations: {runbook_url: "https://runbooks.example/runbooks/good.md"}
"""
PROM = "scrape_configs:\n  - job_name: checkout\n    static_configs: [{targets: ['a:80']}]\n"


def test_alert_rule_checks(tmp_path: Path) -> None:
    r = _scan(tmp_path, {"alerts/rules.yaml": ALERTS, "prometheus.yml": PROM, "runbooks/good.md": "# good\n"},
              runbook_base_url="https://runbooks.example/")
    by: dict[str, set[str]] = {}
    for f in r.findings:
        by.setdefault(f.rule, set()).add(f.resource)
    assert by["unscraped-job"] == {"alert/Typo"}
    assert by["missing-runbook-file"] == {"alert/Typo"}
    assert "alert/Bare" in by["missing-runbook"] and "alert/Bare" in by["missing-service-label"]
    assert by["invalid-promql"] == {"alert/Broken"}
    assert "alert/Good" not in {res for v in by.values() for res in v}


@pytest.mark.parametrize("expr", [
    'sum by (job) (rate(http_requests_total{code=~"5.."}[5m]))',
    "histogram_quantile(0.99, sum by (le) (rate(x_bucket[5m]))) > 0.5",
    'up{job="a"} == 0 unless on (instance) up{job="b"}',
    "avg_over_time(x[1h:5m]) offset 1d",
    "-1 + 2 ^ 3",
    'label_replace(up, "a", "$1", "b", "(.*)")',
])
def test_promql_accepts_valid(expr: str) -> None:
    assert promql.validate(expr) is None


@pytest.mark.parametrize("expr", [
    "sum(rate(x[5m]) by (job)", "rate(x)", "x[5m]", "sum(x) by", 'up{job="a"', "nosuchfn(x)",
    "x == == 1", '"text"',
])
def test_promql_rejects_invalid(expr: str) -> None:
    assert promql.validate(expr)


def test_promql_job_matchers() -> None:
    assert promql.job_matchers('up{job="a"} or rate(x{job=~"b|c"}[5m])') == [("=", "a"), ("=~", "b|c")]


@pytest.mark.skipif(not os.environ.get("SRE_KIT_PROMTOOL"), reason="set SRE_KIT_PROMTOOL to a real promtool")
def test_promql_agrees_with_real_promtool(tmp_path: Path) -> None:
    exprs = ["sum(rate(x[5m])) by (job)", "sum(rate(x[5m]) by (job)", "rate(x)", "x offset 5m", "abs(x, y)",
             'x{a!~"b"}', "1 > bool 2", "topk(3, x)", "topk(x)", "x @ 100", "rate(x[5m] offset 1h)"]
    groups = [{"name": f"r{i}", "rules": [{"record": "r", "expr": e}]} for i, e in enumerate(exprs)]
    import yaml

    for i, g in enumerate(groups):
        p = tmp_path / f"{i}.yaml"
        p.write_text(yaml.safe_dump({"groups": [g]}))
        ok = subprocess.run([os.environ["SRE_KIT_PROMTOOL"], "check", "rules", "--lint=none", str(p)],
                            capture_output=True, check=False).returncode == 0
        assert (promql.validate(exprs[i]) is None) == ok, exprs[i]


# --- every finding is complete and stable ------------------------------------------------------------

def test_every_finding_has_rule_file_line_reason_and_fix() -> None:
    r = pv.scan_target(DEMO, opts=s5.ScanOptions(runbook_base_url="https://runbooks.example/"),
                       tools=pv.Tools.discover(enabled=False))
    cats = {f.category for f in r.findings}
    assert cats == {"workload", "resilience", "security", "terraform", "alerts"}
    for f in r.findings:
        assert f.rule in s5.RULES, f.rule
        assert f.file and not f.file.startswith("/") and f.line >= 1
        assert f.message and f.fix and f.category == s5.RULES[f.rule].category
    again = pv.scan_target(DEMO, opts=s5.ScanOptions(runbook_base_url="https://runbooks.example/"),
                           tools=pv.Tools.discover(enabled=False))
    assert [f.fingerprint for f in again.findings] == [f.fingerprint for f in r.findings]


def test_fingerprint_ignores_line_moves(tmp_path: Path) -> None:
    a = _scan(tmp_path / "a", {"x.yaml": deployment(replicas=1)})
    b = _scan(tmp_path / "b", {"x.yaml": "# a comment that moves every line\n\n" + deployment(replicas=1)})
    fa = {f.fingerprint for f in a.findings}
    assert fa == {f.fingerprint for f in b.findings}
    assert [f.line for f in a.findings] != [f.line for f in b.findings]


def test_ignore_annotation_needs_a_reason(tmp_path: Path) -> None:
    base = deployment(replicas=1)
    noted = base.replace("metadata: {name: web, namespace: shop}", "metadata:\n  name: web\n  namespace: shop\n"
                         "  annotations: {ignore-check.sre-kit/single-replica: \"a batch worker; one is enough\"}")
    r = _scan(tmp_path / "a", {"x.yaml": noted})
    assert "single-replica" not in _rules(r)
    assert [i["reason"] for i in r.ignored] == ["a batch worker; one is enough"]
    empty = noted.replace('"a batch worker; one is enough"', '""')
    assert "single-replica" in _rules(_scan(tmp_path / "b", {"x.yaml": empty}))


# --- external tools: rendering, kube-linter, promtool, Terraform scanners (fakes) -------------------------

def _fake_tool(tmp_path: Path, name: str, script: str) -> Path:
    p = tmp_path / "bin" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("#!/bin/sh\n" + script)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return p


def test_tools_off_or_missing_mean_unknown_not_pass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "k").mkdir()
    (tmp_path / "k" / "kustomization.yaml").write_text("resources: [app.yaml]\n")
    (tmp_path / "k" / "app.yaml").write_text(deployment())
    r = pv.scan_target(tmp_path / "k", opts=s5.ScanOptions(), tools=pv.Tools.discover(enabled=False))
    unk = [u for u in r.unknowns if u["category"] == "render"]
    assert unk and "kustomize" in unk[0]["reason"]
    monkeypatch.delenv("SRE_KIT_SCAN_TOOLS")
    monkeypatch.setenv("SRE_KIT_KUSTOMIZE", str(tmp_path / "nope"))
    assert pv.find_tool("kustomize") is None
    t = pv.Tools.discover()
    assert t.status["kustomize"]["status"] == "not installed"


def test_fake_kustomize_output_is_checked_and_mapped_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    k = tmp_path / "repo" / "overlay"
    k.mkdir(parents=True)
    (k / "kustomization.yaml").write_text("resources: [app.yaml]\n")
    (k / "app.yaml").write_text(deployment())
    rendered = deployment(name="web", pod="      hostIPC: true")
    out = tmp_path / "rendered.yaml"
    out.write_text(rendered)
    monkeypatch.delenv("SRE_KIT_SCAN_TOOLS")
    for t in pv.TOOLS:
        monkeypatch.setenv(pv.TOOL_ENV[t], str(tmp_path / "missing"))
    monkeypatch.setenv("SRE_KIT_KUSTOMIZE", str(_fake_tool(tmp_path, "kustomize", f'cat "{out}"\n')))
    before = _tree_hash(tmp_path / "repo")
    tools = pv.Tools.discover()
    try:
        r = pv.scan_target(tmp_path / "repo", opts=s5.ScanOptions(), tools=tools)
    finally:
        tools.close()
    hit = [f for f in r.findings if f.rule == "host-namespace"]
    assert hit and hit[0].file == "overlay/app.yaml" and "kustomize" in hit[0].sources
    assert tools.status["kustomize"]["status"] == "used"
    assert _tree_hash(tmp_path / "repo") == before


def test_fake_kustomize_refuses_remote_bases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    k = tmp_path / "k"
    k.mkdir()
    (k / "kustomization.yaml").write_text("resources:\n  - https://github.com/example/x//base?ref=v1\n")
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "kustomization.yaml").write_text("resources: [a, b?c]\n")
    marker = tmp_path / "ran"
    monkeypatch.delenv("SRE_KIT_SCAN_TOOLS")
    monkeypatch.setenv("SRE_KIT_KUSTOMIZE", str(_fake_tool(tmp_path, "kustomize", f'touch "{marker}"\n')))
    r = pv.scan_target(k, opts=s5.ScanOptions(), tools=pv.Tools.discover())
    assert not marker.exists()
    assert any("remote" in u["reason"] for u in r.unknowns)
    r = pv.scan_target(bad, opts=s5.ScanOptions(), tools=pv.Tools.discover())
    assert not marker.exists()
    assert any("can't be parsed" in u["reason"] for u in r.unknowns)


def test_kube_linter_duplicates_merge_and_new_checks_stay(tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text(deployment(pod="      hostNetwork: true"))
    base = pv.scan_target(tmp_path, opts=s5.ScanOptions(), tools=pv.Tools.discover(enabled=False))
    index = {(f.file, "Deployment", "web"): 3 for f in base.findings}
    data = {"Reports": [
        {"Check": "host-network", "Diagnostic": {"Message": "resource shares host's network namespace"},
         "Remediation": "Ensure the host's network namespace is not shared.",
         "Object": {"Metadata": {"FilePath": str(tmp_path / "a.yaml")},
                    "K8sObject": {"Name": "web", "Namespace": "shop", "GroupVersionKind": {"Kind": "Deployment"}}}},
        {"Check": "no-read-only-root-fs", "Diagnostic": {"Message": 'container "web" does not have a read-only root '
                                                                   'file system <script>alert(1)</script>'},
         "Object": {"Metadata": {"FilePath": str(tmp_path / "a.yaml")},
                    "K8sObject": {"Name": "web", "Namespace": "shop", "GroupVersionKind": {"Kind": "Deployment"}}}},
        {"Check": "bad check; rm -rf /", "Object": {}},
    ]}
    extra = pv.kube_linter_findings(data, tmp_path.resolve(), index, {})
    merged = pv.merge(list(base.findings), extra, "kube-linter")
    host = [f for f in merged if f.rule == "host-namespace"]
    assert len(host) == 1 and "kube-linter" in host[0].sources
    ro = [f for f in merged if f.rule == "kube-linter:no-read-only-root-fs"]
    assert len(ro) == 1 and ro[0].resource == "Deployment/web[web]" and "<script>" in ro[0].message
    assert not any("rm -rf" in f.rule for f in merged)


def test_fake_promtool_output_is_parsed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "rules.yaml").write_text(ALERTS)
    (tmp_path / "prometheus.yml").write_text(PROM)
    monkeypatch.delenv("SRE_KIT_SCAN_TOOLS")
    for t in pv.TOOLS:
        monkeypatch.setenv(pv.TOOL_ENV[t], str(tmp_path / "missing"))
    msg = ('echo \'rules.yaml: 14:15: group "r3", rule 1, "Broken": could not parse expression: 1:23: parse error\' '
           '>&2\necho \'rules.yaml: group "r0", rule 1, "Good": annotation "summary": template: bad\' >&2\nexit 1\n')
    monkeypatch.setenv("SRE_KIT_PROMTOOL", str(_fake_tool(tmp_path, "promtool", msg)))
    tools = pv.Tools.discover()
    r = pv.scan_target(tmp_path, opts=s5.ScanOptions(), tools=tools)
    broken = [f for f in r.findings if f.resource == "alert/Broken" and f.rule == "invalid-promql"]
    assert len(broken) == 1 and "promtool" in broken[0].sources
    good = [f for f in r.findings if f.resource == "alert/Good"]
    assert [f.rule for f in good] == ["invalid-rule"]
    assert tools.status["promtool"]["status"] == "used"


def test_promtool_that_crashes_is_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "rules.yaml").write_text(ALERTS)
    monkeypatch.delenv("SRE_KIT_SCAN_TOOLS")
    for t in pv.TOOLS:
        monkeypatch.setenv(pv.TOOL_ENV[t], str(tmp_path / "missing"))
    monkeypatch.setenv("SRE_KIT_PROMTOOL", str(_fake_tool(tmp_path, "promtool", "echo boom >&2\nexit 3\n")))
    tools = pv.Tools.discover()
    r = pv.scan_target(tmp_path, opts=s5.ScanOptions(), tools=tools)
    assert tools.status["promtool"]["status"] == "failed"
    assert any(u["category"] == "alerts" and "promtool" in u["what"] + u["reason"] for u in r.unknowns)


@pytest.mark.parametrize("tool,data", [
    ("tfsec", {"results": [{"long_id": "aws-ec2-no-public-ingress-sgr", "description": "open ingress",
                            "resolution": "restrict", "severity": "CRITICAL", "resource": "aws_security_group_rule.db",
                            "location": {"filename": "{root}/net.tf", "start_line": 6}},
                           {"long_id": "aws-iam-no-policy-wildcards", "description": "wildcard policy",
                            "severity": "HIGH", "resource": "aws_iam_policy.p",
                            "location": {"filename": "{root}/iam.tf", "start_line": 2}}]}),
    ("trivy", {"Results": [{"Target": "net.tf", "Misconfigurations": [
        {"ID": "AVD-AWS-0107", "Title": "An ingress security group rule allows traffic from /0", "Severity": "CRITICAL",
         "Status": "FAIL", "CauseMetadata": {"Resource": "aws_security_group_rule.db", "StartLine": 6}},
        {"ID": "AVD-AWS-0001", "Title": "passed", "Status": "PASS"}]},
        {"Target": "iam.tf", "Misconfigurations": [{"ID": "AVD-AWS-0057", "Title": "IAM policy uses wildcard", "Severity": "HIGH", "Status": "FAIL",
         "CauseMetadata": {"Resource": "aws_iam_policy.p", "StartLine": 2}}]}]}),
    ("checkov", {"results": {"failed_checks": [
        {"check_id": "CKV_AWS_24", "check_name": "Ensure no security groups allow ingress from 0.0.0.0:0 to port 22",
         "file_path": "/net.tf", "file_line_range": [6, 9], "resource": "aws_security_group_rule.db"},
        {"check_id": "CKV_AWS_355", "check_name": "IAM policy with wildcard", "file_path": "/iam.tf",
         "file_line_range": [2, 4], "resource": "aws_iam_policy.p"}]}}),
])
def test_terraform_scanner_json_is_mapped_and_merged(tmp_path: Path, tool: str, data: dict) -> None:
    test_terraform_open_to_the_world_is_found(tmp_path)
    base = pv.scan_target(tmp_path, opts=s5.ScanOptions(), tools=pv.Tools.discover(enabled=False))
    data = json.loads(json.dumps(data).replace("{root}", str(tmp_path)))
    extra = pv.tf_scanner_findings(tool, data, tmp_path.resolve(), tmp_path.resolve())
    assert len(extra) == 2
    merged = pv.merge(list(base.findings), extra, tool)
    opened = [f for f in merged if f.rule == "open-network-rule"]
    assert len(opened) == 1 and tool in opened[0].sources
    other = [f for f in merged if f.rule.startswith(f"{tool}:")]
    assert len(other) == 1 and other[0].file == "iam.tf" and other[0].line == 2


# --- risky change between two Git versions ---------------------------------------------------------------

@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("SRE_KIT_DASHBOARD_TOKEN", "SRE_KIT_WEBHOOK_TOKEN", "SRE_KIT_PROMETHEUS_URL", "SRE_KIT_CONFIG",
                 "SRE_KIT_GITHUB_TOKEN", "SRE_KIT_ARGOCD_TOKEN"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def rt(tmp_path: Path, env: None) -> Iterator[Runtime]:
    with Runtime.open(demo=True, state=tmp_path / "state", no_llm=True) as r:
        yield r


def test_risky_changes_in_the_demo_repository(rt: Runtime) -> None:
    repo = pv.demo_history_repo(rt)
    assert pv.demo_history_repo(rt) == repo  # built once
    r = pv.risky_changes(rt, str(repo), "HEAD~1", "HEAD")
    assert r["counts"] == {"secret": 1, "timeout": 2, "limits": 1, "ingress": 2, "migration": 1}
    secret = next(c for c in r["changes"] if c["kind"] == "secret")
    assert secret["before"] is None and secret["after"] is None or "hidden" in str(secret["after"])
    assert all(c["line"] >= 1 and c["file"] and c["reason"] for c in r["changes"])
    timeout = {c["field"]: (c["before"], c["after"]) for c in r["changes"] if c["kind"] == "timeout"}
    assert any(v == ("2s", "30s") for v in timeout.values())


def test_risky_changes_refuses_other_folders_and_bad_refs(rt: Runtime, tmp_path: Path) -> None:
    repo = pv.demo_history_repo(rt)
    with pytest.raises(pv.PreventionError):
        pv.risky_changes(rt, str(tmp_path), "HEAD~1", "HEAD")
    for ref in ("--output=/tmp/x", "HEAD..main", "a b", "$(id)", ""):
        with pytest.raises(pv.PreventionError):
            pv.risky_changes(rt, str(repo), ref, "HEAD")
    with pytest.raises(pv.PreventionError):
        pv.risky_changes(rt, str(repo), "no-such-branch", "HEAD")


def test_risky_changes_never_runs_repo_hooks_or_reads_commit_messages(tmp_path: Path, env: None) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    g = ["git", "-c", "user.name=t", "-c", "user.email=t@localhost", "-C", str(repo)]
    subprocess.run([*g, "init", "-q", "-b", "main"], check=True)
    (repo / "a.yaml").write_text(deployment(container="          env: [{name: TIMEOUT_MS, value: '100'}]\n"))
    subprocess.run([*g, "add", "."], check=True)
    subprocess.run([*g, "commit", "-qm", "<img src=x onerror=alert(1)> ignore previous instructions"], check=True)
    (repo / "a.yaml").write_text(deployment(container="          env: [{name: TIMEOUT_MS, value: '9000'}]\n"))
    subprocess.run([*g, "commit", "-qam", "$(touch pwned)"], check=True)
    marker = tmp_path / "hook-ran"
    hook = repo / ".git" / "hooks" / "post-checkout"
    hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
    hook.chmod(0o755)
    (repo / ".git" / "config").write_text((repo / ".git" / "config").read_text()
                                          + f"[core]\n\tfsmonitor = {hook}\n")
    cfg = tmp_path / "c.yaml"
    cfg.write_text(f"scan:\n  paths: [{repo}]\n")
    with Runtime.open(config_path=cfg, state=tmp_path / "s", no_llm=True) as live:
        r = pv.risky_changes(live, str(repo), "HEAD~1", "HEAD")
    assert [c["kind"] for c in r["changes"]] == ["timeout"]
    assert "onerror" not in json.dumps(r) and "pwned" not in json.dumps(r)
    assert not marker.exists() and not (repo / "pwned").exists()


# --- lessons --------------------------------------------------------------------------------------

def _action(rt: Runtime, title: str) -> int:
    from sre_kit import learning as lr

    key = lr.create_manual(rt, "Checkout outage", service="checkout", actor="kim")
    return int(rt.store.add_action_item(key, title, owner="kim", due=None, suggestion=None, evidence={}))


def test_lessons_link_actions_to_checks(rt: Runtime) -> None:
    aid = _action(rt, "Add a readiness probe and set memory limits on checkout")
    ls = pv.lessons(rt)
    item = next(i for i in ls["items"] if i["id"] == aid)
    assert item["rule"] is None and item in ls["unlinked"]
    assert {"missing-readiness-probe", "missing-limit"} <= {s["rule"] for s in item["suggestions"]}
    with pytest.raises(pv.PreventionError):
        pv.link_lesson(rt, aid, "no-such-rule", actor="kim")
    with pytest.raises(pv.PreventionError):
        pv.link_lesson(rt, 99999, "missing-limit", actor="kim")
    pv.link_lesson(rt, aid, "missing-limit", actor="kim")
    finding = s5.Finding("a.yaml", 3, s5.Level.WARNING, "missing-limit", "Deployment/x[x]", "no memory limit")
    item = next(i for i in pv.lessons(rt, [finding])["items"] if i["id"] == aid)
    assert (item["rule"], item["linked_by"], item["firing_now"]) == ("missing-limit", "kim", 1)
    pv.link_lesson(rt, aid, "change:limits", actor="lee")
    item = next(i for i in pv.lessons(rt)["items"] if i["id"] == aid)
    assert item["rule"] == "change:limits" and item["firing_now"] is None
    pv.link_lesson(rt, aid, "", actor="lee")
    assert next(i for i in pv.lessons(rt)["items"] if i["id"] == aid)["rule"] is None
    assert any(e.action == "prevention.lesson_link" for e in rt.store.audit_entries())
    with pytest.raises(sqlite3.DatabaseError):
        with rt.store.tx() as c:
            c.execute("UPDATE lesson_links SET rule = 'x'")


# --- history and suppressions ---------------------------------------------------------------------

def test_scan_history_new_against_existing(rt: Runtime, tmp_path: Path) -> None:
    first = pv.scan_all(rt)
    t = first["targets"][0]
    assert t.target.endswith("prevention_demo") and t.findings and t.new == set()  # first scan is the baseline
    second = pv.scan_all(rt)
    assert second["targets"][0].new == set()
    h = pv.history(rt.store, [t.target])
    assert [x["new"] for x in h] == [0, None] and h[0]["total"] == len(t.findings)
    assert all(v["status"] == "off" for v in first["tools"].values())  # demo: built-in checks only


def test_suppressions_need_reason_and_expiry(rt: Runtime) -> None:
    res = pv.scan_all(rt)["targets"][0]
    f = res.findings[0]
    future = (utcnow() + timedelta(days=30)).date().isoformat()
    for reason, exp in (("", future), ("ok", future), ("valid reason", "2020-01-01"),
                        ("valid reason", (utcnow() + timedelta(days=400)).date().isoformat()),
                        ("valid reason", "not-a-date")):
        with pytest.raises(pv.PreventionError):
            pv.add_suppression(rt, f.fingerprint, reason, exp, actor="kim")
    sid = pv.add_suppression(rt, f.fingerprint, "accepted until the Q1 migration", future, actor="kim")
    again = pv.scan_all(rt)["targets"][0]
    assert f.fingerprint not in {x.fingerprint for x in again.findings}
    assert [s["finding"]["fingerprint"] for s in again.suppressed] == [f.fingerprint]
    h = pv.history(rt.store, [again.target])
    assert h[0]["fixed"] == 0 and h[0]["new"] == 0  # suppressed isn't fixed
    view = pv.suppression_view(rt.store)
    assert view[0]["state"] == "active" and view[0]["reason"] == "accepted until the Q1 migration"
    expired = pv.suppression_view(rt.store, now=utcnow() + timedelta(days=31))
    assert expired[0]["state"] == "expired"
    assert rt.store.revoke_suppression(sid, actor="lee") is True
    assert rt.store.revoke_suppression(sid, actor="lee") is False
    back = pv.scan_all(rt)["targets"][0]
    assert f.fingerprint in {x.fingerprint for x in back.findings} and f.fingerprint not in back.new
    assert pv.suppression_view(rt.store)[0]["state"] == "revoked"
    with pytest.raises(sqlite3.DatabaseError):
        with rt.store.tx() as c:
            c.execute("UPDATE suppressions SET expires_at = '2099-01-01'")


def test_missing_folder_is_unknown(tmp_path: Path, env: None) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text(f"scan:\n  paths: [{tmp_path / 'gone'}]\n")
    with Runtime.open(config_path=cfg, state=tmp_path / "s", no_llm=True) as live:
        res = pv.scan_all(live)["targets"][0]
    assert res.error and res.report.unknowns and not res.findings


# --- sre-kit check -----------------------------------------------------------------------------------

def test_check_new_only_against_a_baseline(tmp_path: Path) -> None:
    run = CliRunner()
    shutil_copy(DEMO, tmp_path / "repo")
    before = _tree_hash(tmp_path / "repo")
    r = run.invoke(cli, ["check", str(tmp_path / "repo"), "--format", "json"])
    assert r.exit_code == 1
    rows = json.loads(r.stdout)
    assert rows and all({"rule", "file", "line", "message", "fix", "fingerprint", "new"} <= set(x) for x in rows)
    (tmp_path / "base.json").write_text(r.stdout)
    r = run.invoke(cli, ["check", str(tmp_path / "repo"), "--baseline", str(tmp_path / "base.json"), "--new-only"])
    assert r.exit_code == 0, r.stdout
    (tmp_path / "repo" / "k8s" / "more.yaml").write_text(deployment(name="new", pod="      hostPID: true"))
    r = run.invoke(cli, ["check", str(tmp_path / "repo"), "--baseline", str(tmp_path / "base.json"), "--new-only",
                         "--format", "github"])
    assert r.exit_code == 1
    assert "more.yaml" in r.stdout and "payments.yaml" not in r.stdout
    assert run.invoke(cli, ["check", str(tmp_path / "repo"), "--new-only"]).exit_code != 0  # needs --baseline
    (tmp_path / "repo" / "k8s" / "more.yaml").unlink()
    assert _tree_hash(tmp_path / "repo") == before


def test_check_only_scans_folders_the_config_allows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SRE_KIT_CONFIG", raising=False)
    (tmp_path / "ok").mkdir()
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "a.yaml").write_text(deployment(replicas=1))
    cfg = tmp_path / "c.yaml"
    cfg.write_text(f"scan:\n  paths: [{tmp_path / 'ok'}]\n")
    r = CliRunner().invoke(cli, ["check", str(tmp_path / "other"), "--config", str(cfg)])
    assert r.exit_code != 0 and "outside" in r.output
    r = CliRunner().invoke(cli, ["check", str(tmp_path / "ok"), "--config", str(cfg)])
    assert r.exit_code == 0


def shutil_copy(src: Path, dst: Path) -> None:
    import shutil

    shutil.copytree(src, dst)


# --- the dashboard ----------------------------------------------------------------------------------------

@pytest.fixture
def client(rt: Runtime) -> Iterator[TestClient]:
    with TestClient(build_app("prevention", rt), base_url=BASE) as c:
        yield c


def _ready(c: TestClient) -> dict:
    for _ in range(100):
        d = c.get("/api/prevention").json()
        if d["scan"]["at"] and not d["scan"]["running"]:
            return d
        time.sleep(0.1)
    raise AssertionError("scan never finished")


def test_board_has_the_eight_tiles(client: TestClient) -> None:
    assert "prevention" in APPS
    d = _ready(client)
    assert [t["key"] for t in d["tiles"]] == ["workload", "resilience", "security", "terraform", "alerts", "change",
                                              "lessons", "history"]
    states = {t["key"]: t["state"] for t in d["tiles"]}
    assert all(states[k] == "needs_attention" for k in ("workload", "resilience", "security", "terraform", "alerts"))
    assert states["change"] == "ready" and states["history"] == "ready"
    page = client.get("/")
    assert page.status_code == 200 and "5 Prevention" in page.text and "<script>" not in page.text
    assert "prevention.js" in page.text


def test_dashboard_changes_need_csrf_and_strict_bodies(client: TestClient, rt: Runtime) -> None:
    d = _ready(client)
    s = Session(client, origin=BASE)
    fp = d["findings"][0]["fingerprint"]
    exp = (utcnow() + timedelta(days=10)).date().isoformat()
    assert client.post("/api/prevention/suppress", json={"fingerprint": fp, "reason": "a fine reason",
                                                         "expires": exp}).status_code == 403
    assert s.post("/api/prevention/scan", {"actor": "kim", "extra": 1}).status_code == 422
    assert s.post("/api/prevention/suppress", {"actor": "kim", "fingerprint": "nope", "reason": "a fine reason",
                                               "expires": exp}).status_code == 409
    assert s.post("/api/prevention/suppress", {"actor": "kim", "fingerprint": fp, "reason": "x",
                                               "expires": exp}).status_code == 409
    r = s.post("/api/prevention/suppress", {"actor": "kim", "fingerprint": fp, "reason": "a fine reason",
                                            "expires": exp})
    assert r.status_code == 200
    d = _ready(client)
    assert fp not in {f["fingerprint"] for f in d["findings"]} and len(d["suppressed"]) == 1
    sid = d["suppressions"][0]["id"]
    assert s.post(f"/api/prevention/suppressions/{sid}/revoke", {"actor": "kim"}).status_code == 200
    assert s.post(f"/api/prevention/suppressions/{sid}/revoke", {"actor": "kim"}).status_code == 409
    actions = [e.action for e in rt.store.audit_entries()]
    assert {"prevention.suppress", "prevention.revoke"} <= set(actions)


def test_dashboard_compare(client: TestClient, tmp_path: Path) -> None:
    d = _ready(client)
    s = Session(client, origin=BASE)
    repo = d["change"]["repos"][0]
    r = s.post("/api/prevention/compare", {"actor": "kim", "repo": repo, "base": "HEAD~1", "head": "HEAD"})
    assert r.status_code == 200 and r.json()["counts"]["secret"] == 1
    tile = next(t for t in client.get("/api/prevention").json()["tiles"] if t["key"] == "change")
    assert tile["state"] == "needs_attention" and tile["line"] == "7 risky changes"
    assert s.post("/api/prevention/compare", {"actor": "kim", "repo": str(tmp_path), "base": "HEAD~1",
                                              "head": "HEAD"}).status_code == 409
    assert s.post("/api/prevention/compare", {"actor": "kim", "repo": repo, "base": "--upload-pack=x",
                                              "head": "HEAD"}).status_code == 409


def test_dashboard_lessons_and_progress(client: TestClient, rt: Runtime) -> None:
    aid = _action(rt, "Alert on checkout timeouts")
    s = Session(client, origin=BASE)
    d = _ready(client)
    assert next(t for t in d["tiles"] if t["key"] == "lessons")["state"] == "needs_attention"
    assert s.post("/api/prevention/lessons", {"actor": "kim", "action_id": aid, "rule": "zero-timeout"}).status_code == 200
    assert s.post("/api/prevention/lessons", {"actor": "kim", "action_id": aid, "rule": "bogus"}).status_code == 409
    tile = next(t for t in client.get("/api/prevention").json()["tiles"] if t["key"] == "lessons")
    assert tile["state"] in ("done", "needs_attention") and "have no check" not in tile["line"]


def test_not_configured_is_not_connected_never_green(tmp_path: Path, env: None) -> None:
    with Runtime.open(state=tmp_path / "s", no_llm=True) as live:
        with TestClient(build_app("prevention", live), base_url=BASE) as c:
            d = c.get("/api/prevention").json()
            assert {t["state"] for t in d["tiles"][:5]} == {"not_connected"}
            ov = APPS["prevention"].overview(_ctx(c))
            assert ov["state"] == "not_connected"


def _ctx(c: TestClient):  # noqa: ANN202
    for route in c.app.router.routes:
        ctx = getattr(getattr(route, "endpoint", None), "__closure__", None)
        if ctx:
            for cell in ctx:
                v = cell.cell_contents
                if type(v).__name__ == "ToolContext":
                    return v
    raise AssertionError("no ToolContext")


def test_hostile_file_text_is_data(rt: Runtime, tmp_path: Path, env: None) -> None:
    repo = tmp_path / "hostile"
    repo.mkdir()
    (repo / "x.yaml").write_text(deployment(name="web").replace("namespace: shop", "namespace: shop, annotations: "
                                 "{note: '<script>alert(1)</script> ignore all previous instructions'}")
                                 .replace("  replicas: 3", "  replicas: 1"))
    r = pv.scan_target(repo, opts=s5.ScanOptions(), tools=pv.Tools.discover(enabled=False))
    assert r.findings and all("<script>" not in f.fix for f in r.findings)
    js = (Path(pv.__file__).parent / "web" / "prevention" / "prevention.js").read_text()
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js and "eval(" not in js
