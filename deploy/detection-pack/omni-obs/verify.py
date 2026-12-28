"""Prove the omni-obs patches against a checkout of omni-obs-platform, without changing it.

    .venv/bin/python deploy/detection-pack/omni-obs/verify.py --repo ~/omni-obs-platform

Steps, all in a temporary clone (the checkout you name is only read):

1. ``kustomize build kubernetes/overlays/single`` before the patches.
2. Apply 0001-0003 in order (``git apply --check`` then ``git am``), and build again.
3. For both builds: list ``job="..."`` rule matchers that no scrape job provides, check the
   ``rule_files`` / ``scrape_config_files`` globs, and run ``promtool check config`` on the
   exact files the Prometheus pod would mount.
4. Run the promtool proof tests in ``proof/`` (Thanos-shaped series: the query SLO alerts
   fire after the patches; ``QueryLatencyP99High`` cannot fire before them).
5. Compare ``proof/before`` and ``proof/after`` with the builds (``--update`` rewrites them).

Exit status 0 only if every step passes. Needs git and kustomize (or kubectl); promtool
comes from ``$SRE_KIT_PROMTOOL`` or PATH, and its steps are reported as skipped without it.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from sre_kit.pack import dead_job_selectors, glob_problems, layout_prometheus, prometheus_from_manifest

HERE = Path(__file__).resolve().parent
OVERLAY = "kubernetes/overlays/single"
HEADER = ("# Extracted from `kustomize build kubernetes/overlays/single` of omni-obs-platform {what}.\n"
          "# Regenerate with: python deploy/detection-pack/omni-obs/verify.py --repo <omni-obs checkout> --update\n")


def _run(argv: list[str], cwd: Path | None = None) -> str:
    return subprocess.run(argv, cwd=cwd, check=True, capture_output=True, text=True).stdout


def _kustomize(repo: Path) -> str:
    if shutil.which("kustomize"):
        return _run(["kustomize", "build", OVERLAY], cwd=repo)
    return _run(["kubectl", "kustomize", OVERLAY], cwd=repo)


def promtool() -> str | None:
    """The promtool binary: ``$SRE_KIT_PROMTOOL``, else PATH."""
    env = os.environ.get("SRE_KIT_PROMTOOL")
    return env if env and Path(env).is_file() else shutil.which("promtool")


def _rules(manifest: str) -> str:
    docs = [d for d in yaml.safe_load_all(manifest) if isinstance(d, dict)]
    return next(d for d in docs if d.get("kind") == "ConfigMap"
                and d["metadata"]["name"] == "prometheus-rules")["data"]["slo-burn-rates.yaml"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", type=Path, required=True, help="omni-obs-platform checkout (read only)")
    ap.add_argument("--update", action="store_true", help="rewrite proof/before and proof/after")
    args = ap.parse_args(argv)
    patches = sorted(HERE.glob("0*.patch"))
    pt = promtool()
    failures: list[str] = []

    def report(ok: bool, what: str) -> None:
        print(("PASS " if ok else "FAIL ") + what)
        if not ok:
            failures.append(what)

    with tempfile.TemporaryDirectory(prefix="sre-kit-omni-") as tmp:
        clone = Path(tmp) / "repo"
        _run(["git", "clone", "--quiet", "--no-hardlinks", str(args.repo.resolve()), str(clone)])
        builds = {"before": _kustomize(clone)}
        for p in patches:
            try:
                _run(["git", "apply", "--check", str(p)], cwd=clone)
                _run(["git", "-c", "user.name=sre-kit verify", "-c", "user.email=verify@localhost",
                      "am", "--quiet", str(p)], cwd=clone)
            except subprocess.CalledProcessError as exc:
                report(False, f"{p.name} applies: {exc.stderr.strip()}")
                return 1
            report(True, f"{p.name} applies")
        builds["after"] = _kustomize(clone)

        for when, manifest in builds.items():
            cfg, files = prometheus_from_manifest(manifest)
            scrape = [t for path, t in files.items() if path.startswith("/etc/sre-kit/scrape.d/")]
            rules = [t for path, t in files.items() if "/rules" in path and path.endswith((".yaml", ".yml"))]
            dead = dead_job_selectors(rules, cfg, scrape)
            if when == "before":
                report("thanos-query" in dead, "before: job=\"thanos-query\" has no scrape job "
                       f"(dead rules: {sorted(dead.get('thanos-query', []))})")
            else:
                report(not dead, f"after: every job=\"...\" in the rules has a scrape job {dict(dead) or ''}")
                report(not glob_problems(cfg), f"after: rule and scrape globs load {glob_problems(cfg) or ''}")
            if pt and when == "after":
                root = Path(tmp) / f"layout-{when}"
                out = subprocess.run([pt, "check", "config", str(layout_prometheus(manifest, root))],
                                     capture_output=True, text=True)
                report(out.returncode == 0, "after: promtool check config" + ("" if out.returncode == 0
                                                                             else "\n" + out.stdout + out.stderr))
            proof = HERE / "proof" / when
            what = "6963468 (before the patches)" if when == "before" else "with 0001-0003 applied"
            expected = {"prometheus.yml": HEADER.format(what=what) + cfg,
                        "slo-burn-rates.yaml": HEADER.format(what=what) + _rules(manifest)}
            for name, text in expected.items():
                if args.update:
                    proof.mkdir(parents=True, exist_ok=True)
                    (proof / name).write_text(text)
                elif when == "after":
                    same = (proof / name).is_file() and (proof / name).read_text() == text
                    report(same, f"proof/{when}/{name} matches the build")

    if pt:
        for test in ("after.test.yaml", "before.test.yaml"):
            out = subprocess.run([pt, "test", "rules", test], cwd=HERE / "proof", capture_output=True, text=True)
            report(out.returncode == 0, f"promtool test rules proof/{test}" + (
                "" if out.returncode == 0 else "\n" + out.stdout + out.stderr))
    else:
        print("SKIP promtool steps: set SRE_KIT_PROMTOOL or put promtool on PATH")
    print(f"\n{len(failures)} failed" if failures else "\nall checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
