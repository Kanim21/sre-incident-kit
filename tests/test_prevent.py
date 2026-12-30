"""Stage 5: guardrail checks and CI exit codes."""

from __future__ import annotations

from pathlib import Path


from sre_kit.stages.s5_prevent import Level, exit_code, scan

MANIFESTS = Path(__file__).resolve().parents[1] / "fixtures" / "sample_manifests"
#: the checks that existed before Phase 8 (it added resilience, security and alert checks)
OLD_RULES = {"missing-request", "missing-limit", "mutable-image-tag", "missing-readiness-probe", "zero-timeout",
             "missing-runbook", "unlinked-adr", "yaml-parse-error"}


def rules(findings) -> set[tuple[str, str]]:
    return {(f.rule, f.resource) for f in findings}


def test_bad_deployment_flags_every_rule() -> None:
    found = scan(MANIFESTS / "bad_deployment.yaml")
    r = rules(found)
    assert ("missing-request", "Deployment/checkout[checkout]") in r  # memory request missing
    assert ("missing-limit", "Deployment/checkout[checkout]") in r
    assert ("mutable-image-tag", "Deployment/checkout[checkout]") in r  # :latest
    assert ("mutable-image-tag", "Deployment/checkout[envoy]") in r  # untagged
    assert ("missing-readiness-probe", "Deployment/checkout[checkout]") in r
    assert ("zero-timeout", "Ingress/checkout") in r
    assert ("zero-timeout", "Deployment/checkout") in r  # livenessProbe.timeoutSeconds: 0
    assert exit_code(found) == 1
    # the original checks report the document start line; Phase 8 checks point at the exact key
    assert all(f.line in (2, 29) for f in found if f.rule in OLD_RULES)


def test_good_deployment_is_clean() -> None:
    found = scan(MANIFESTS / "good_deployment.yaml")
    assert found == []
    assert exit_code(found) == 0


def test_cpu_limit_is_only_a_warning(tmp_path: Path) -> None:
    (tmp_path / "d.yaml").write_text(
        "kind: Deployment\nmetadata: {name: x}\nspec:\n  template:\n    spec:\n      containers:\n"
        "      - name: x\n        image: x:1.0\n        readinessProbe: {tcpSocket: {port: 80}}\n"
        "        resources: {requests: {cpu: 1, memory: 1Gi}, limits: {memory: 1Gi}}\n"
    )
    found = [f for f in scan(tmp_path) if f.rule in OLD_RULES]  # Phase 8 adds resilience/security checks
    assert [(f.rule, f.level) for f in found] == [("missing-limit", Level.WARNING)]
    assert exit_code(found) == 0
    assert exit_code(found, Level.WARNING) == 1


def test_cronjob_digest_and_terraform(tmp_path: Path) -> None:
    (tmp_path / "cj.yaml").write_text(
        "kind: CronJob\nmetadata: {name: nightly}\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n"
        "          securityContext: {runAsNonRoot: true}\n"
        "          containers:\n          - name: job\n            image: repo/job@sha256:abc\n"
        "            resources: {requests: {cpu: 1, memory: 1Gi}, limits: {cpu: 1, memory: 1Gi}}\n"
    )
    (tmp_path / "lb.tf").write_text('resource "aws_lb" "x" {\n  idle_timeout = 0\n  name = "x"\n}\n')
    found = scan(tmp_path)
    assert [(f.file, f.line, f.rule) for f in found] == [("lb.tf", 2, "zero-timeout")]


def test_alert_rules_runbook_and_adr(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "0001-ok.md").write_text("# ADR\n")
    (tmp_path / "rules.yaml").write_text(
        "groups:\n- name: slo\n  rules:\n"
        "  - alert: Good\n    expr: up == 0\n    labels: {service: a}\n"
        "    annotations: {runbook_url: 'https://rb', adr: docs/0001-ok.md}\n"
        "  - alert: NoRunbook\n    expr: up == 0\n    labels: {service: a}\n    annotations: {adr: docs/9999-missing.md}\n"
        "  - record: job:rate5m\n    expr: sum(rate(x[5m]))\n"
    )
    assert rules(scan(tmp_path)) == {("missing-runbook", "alert/NoRunbook"), ("unlinked-adr", "alert/NoRunbook")}


def test_parse_error_is_critical(tmp_path: Path) -> None:
    (tmp_path / "broken.yaml").write_text("kind: Deployment\nspec: [unclosed\n")
    found = scan(tmp_path)
    assert found[0].rule == "yaml-parse-error" and exit_code(found) == 1
