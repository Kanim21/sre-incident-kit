"""Static checks for the detection pack and for Prometheus configs built from it.

All of this reads text; nothing here talks to a cluster or a Prometheus server.

* :func:`dead_job_selectors` finds ``job="..."`` matchers in alert and recording rules that
  no scrape job produces (the omni-obs ``job="thanos-query"`` bug).
* :func:`glob_problems` finds ``rule_files`` / ``scrape_config_files`` entries that Prometheus
  rejects at startup (a wildcard anywhere but the last path element).
* :func:`layout_prometheus` writes a built manifest's ``prometheus.yml`` and every file it
  mounts into a directory, so ``promtool check config`` can load exactly what the pod would.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

#: ``job="x"`` (equality only: ``=~`` and ``!=`` are not names a scrape job must provide)
_JOB_EQ = re.compile(r'(?<![\w!=~])job\s*=\s*"([^"]*)"')
#: Prometheus accepts a wildcard only in the last path element (config.go, patRulePath)
_PAT_PATH = re.compile(r"^[^*]*(\*[^/]*)?$")


def _rule_docs(text: str) -> list[dict[str, Any]]:
    out = []
    for doc in yaml.safe_load_all(text):
        if isinstance(doc, dict) and doc.get("kind") == "PrometheusRule":
            doc = doc.get("spec") or {}
        if isinstance(doc, dict):
            out.append(doc)
    return out


def rule_job_selectors(text: str) -> dict[str, set[str]]:
    """``{job name: {rule names that select it with job="..."}}`` for one rule file."""
    out: dict[str, set[str]] = {}
    for doc in _rule_docs(text):
        for group in doc.get("groups") or []:
            for rule in group.get("rules") or []:
                name = rule.get("alert") or rule.get("record") or "?"
                for job in _JOB_EQ.findall(str(rule.get("expr", ""))):
                    out.setdefault(job, set()).add(name)
    return out


def scrape_job_names(prometheus_yml: str, scrape_files: Iterable[str] = ()) -> set[str]:
    """Job names from ``scrape_configs`` in ``prometheus.yml`` and any scrape config files."""
    names: set[str] = set()
    for text in [prometheus_yml, *scrape_files]:
        doc = yaml.safe_load(text) or {}
        for sc in doc.get("scrape_configs") or []:
            if isinstance(sc, dict) and sc.get("job_name"):
                names.add(str(sc["job_name"]))
    return names


def dead_job_selectors(rule_texts: Iterable[str], prometheus_yml: str,
                       scrape_files: Iterable[str] = ()) -> dict[str, set[str]]:
    """Jobs that rules select but no scrape job provides: ``{job: {rule names}}``.

    A rule can also see series that arrive with ``honor_labels`` from a federation or a
    remote write; those jobs are not visible in the config and show up here too.
    """
    jobs = scrape_job_names(prometheus_yml, scrape_files)
    dead: dict[str, set[str]] = {}
    for text in rule_texts:
        for job, rules in rule_job_selectors(text).items():
            if job not in jobs:
                dead.setdefault(job, set()).update(rules)
    return dead


def glob_problems(prometheus_yml: str) -> list[str]:
    """``rule_files`` / ``scrape_config_files`` entries Prometheus refuses to load."""
    doc = yaml.safe_load(prometheus_yml) or {}
    return [f"{key}: {p!r} has a wildcard before the last path element"
            for key in ("rule_files", "scrape_config_files")
            for p in doc.get(key) or [] if not _PAT_PATH.match(str(p))]


def prometheus_from_manifest(manifest: str, deployment: str = "prometheus",
                             container: str = "prometheus") -> tuple[str, dict[str, str]]:
    """``(prometheus.yml, {mount path: file text})`` for the Prometheus container in a
    built manifest: every ConfigMap-backed file mounted into it, keyed by its path."""
    docs = [d for d in yaml.safe_load_all(manifest) if isinstance(d, dict)]
    cms = {d["metadata"]["name"]: d.get("data") or {} for d in docs if d.get("kind") == "ConfigMap"}
    dep = next(d for d in docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == deployment)
    spec = dep["spec"]["template"]["spec"]
    vols = {v["name"]: v for v in spec.get("volumes") or []}
    ctr = next(c for c in spec["containers"] if c["name"] == container)
    files: dict[str, str] = {}
    for m in ctr.get("volumeMounts") or []:
        cm = (vols.get(m["name"]) or {}).get("configMap")
        if not cm:
            continue
        data = cms[cm["name"]]
        if m.get("subPath"):
            files[m["mountPath"]] = data[m["subPath"]]
        else:
            for key, text in data.items():
                files[f"{m['mountPath'].rstrip('/')}/{key}"] = text
    cfg_path = next((p for p in files if p.endswith("/prometheus.yml")), None)
    if cfg_path is None:
        raise ValueError("no prometheus.yml mounted into the Prometheus container")
    return files[cfg_path], files


def layout_prometheus(manifest: str, root: Path) -> Path:
    """Write the Prometheus container's mounted files under ``root`` (absolute paths rebased)
    and return the rebased ``prometheus.yml``, ready for ``promtool check config``."""
    root = root.resolve()
    _, files = prometheus_from_manifest(manifest)
    sa = "/var/run/secrets/kubernetes.io/serviceaccount"
    files.setdefault(f"{sa}/token", "placeholder")
    files.setdefault(f"{sa}/ca.crt", "")
    cfg = None
    for path, text in files.items():
        for prefix in ("/etc/", "/var/run/"):
            text = re.sub(r"(?<=[\s'\"\[,])" + re.escape(prefix), str(root) + prefix, text)
        target = root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        if path.endswith("/prometheus.yml"):
            cfg = target
    assert cfg is not None
    return cfg
