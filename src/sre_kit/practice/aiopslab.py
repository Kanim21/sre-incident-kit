"""AIOpsLab: the kit's answer in the benchmark's own format; its scoring is left alone.

AIOpsLab (github.com/microsoft/AIOpsLab, commit pinned in targets.py) runs a problem,
asks an agent for actions with ``async get_action(state) -> str``, and grades the reply
that contains one fenced ``submit(...)`` call. The kit takes part in two task types:

* detection: ``submit("Yes")`` or ``submit("No")``: is any signal group firing?
* localization: ``submit(["svc", ...])``: the services with firing signals, worst first.

Analysis tasks need values the documentation does not list, and mitigation tasks would
need the kit to change the cluster, so both are skipped and reported as skipped.

AIOpsLab runs in its own Python environment, so the connector there
(``connectors/aiopslab_agent.py``) asks the kit for its answer by running
``sre-kit practice answer --config <file>``, which only reads Prometheus.
The cluster is a kind cluster the kit made, ``sre-kit-aiopslab``, with its own kubeconfig;
AIOpsLab is started with ``KUBECONFIG`` set to that file, so it never sees another cluster.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sre_kit.lab import LabRefused, Result, Runner, subprocess_runner
from sre_kit.practice.targets import AIOPSLAB_COMMIT

CLUSTER = "sre-kit-aiopslab"
SUPPORTED = ("detection", "localization")
_PID = re.compile(r"^[a-z0-9_-]{1,120}$")


def task_type(pid: str) -> str | None:
    """The task type from an AIOpsLab problem id such as ``k8s_target_port-misconfig-detection-1``."""
    for t in ("detection", "localization", "analysis", "mitigation"):
        if f"-{t}-" in pid or pid.endswith(f"-{t}"):
            return t
    return None


def plan(pids: Sequence[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """(problems to try, [(problem, why skipped)])."""
    run, skipped = [], []
    for pid in pids:
        t = task_type(pid)
        if not _PID.match(pid):
            skipped.append((pid, "not an AIOpsLab problem id"))
        elif t in SUPPORTED:
            run.append(pid)
        elif t == "analysis":
            skipped.append((pid, "analysis answers use values the AIOpsLab docs don't list"))
        elif t == "mitigation":
            skipped.append((pid, "mitigation would need the kit to change the cluster, which it never does"))
        else:
            skipped.append((pid, "unknown task type"))
    return run, skipped


def kit_answer(results: Sequence[Any]) -> dict[str, Any]:
    """From signal results: whether anything fires, and the services with firing checks, worst first."""
    count: dict[str, int] = {}
    for r in results:
        if r.state == "firing" and r.service and r.service != "cluster":
            count[r.service] = count.get(r.service, 0) + 1
    services = sorted(count, key=lambda s: (-count[s], s))
    unknown = sum(1 for r in results if r.state in ("unknown", "not_configured"))
    with_data = sum(1 for r in results if r.state in ("firing", "warning", "healthy"))
    return {"firing": bool(count), "services": services, "unknown_checks": unknown, "checks_with_data": with_data}


def submit_text(task: str, answer: dict[str, Any]) -> str:
    """The reply AIOpsLab grades: one fenced block with one submit(...) call."""
    if task == "detection":
        call = f'submit({json.dumps("Yes" if answer["firing"] else "No")})'
    elif task == "localization":
        call = f"submit({json.dumps(list(answer['services'][:3]))})"
    else:
        raise ValueError(f"unsupported task type {task!r}")
    return f"```\n{call}\n```"


@dataclass
class AiopsLab:
    """Create and delete the kit's own kind cluster for AIOpsLab, and run problems through the connector."""

    state: Path
    checkout: Path
    runner: Runner = subprocess_runner

    @property
    def kubeconfig(self) -> Path:
        return self.state / "aiopslab" / "kubeconfig"

    def run(self, argv: Sequence[str], stdin: str | None = None) -> Result:
        return self.runner(list(argv), stdin)

    def kind_config(self) -> Path:
        for name in ("kind-config-arm.yaml", "kind-config-x86.yaml"):
            p = self.checkout / "kind" / name
            if p.exists():
                return p
        raise LabRefused(f"no kind config in {self.checkout / 'kind'}")

    def exists(self) -> bool:
        r = self.run(["kind", "get", "clusters"])
        return CLUSTER in r.stdout.split()

    def up(self) -> None:
        self.kubeconfig.parent.mkdir(parents=True, exist_ok=True)
        if not self.exists():
            r = self.run(["kind", "create", "cluster", "--name", CLUSTER, "--config", str(self.kind_config()),
                          "--kubeconfig", str(self.kubeconfig), "--wait", "180s"])
            if r.returncode != 0:
                raise LabRefused(f"kind create cluster failed: {(r.stderr or r.stdout).strip()[:300]}")

    def down(self) -> None:
        if not self.exists():
            return
        self.run(["kind", "delete", "cluster", "--name", CLUSTER, "--kubeconfig", str(self.kubeconfig)])

    def env(self, kit_bin: str, config: Path) -> dict[str, str]:
        return {"KUBECONFIG": str(self.kubeconfig), "SRE_KIT_BIN": kit_bin, "SRE_KIT_CONFIG": str(config)}

    def check_commit(self) -> str:
        r = self.run(["git", "-C", str(self.checkout), "rev-parse", "HEAD"])
        head = r.stdout.strip()
        if r.returncode != 0 or not head.startswith(AIOPSLAB_COMMIT):
            raise LabRefused(f"AIOpsLab at {self.checkout} is {head[:12] or 'not a git checkout'}; the connector "
                             f"was written for commit {AIOPSLAB_COMMIT}")
        return head


def connector_path() -> Path:
    return Path(__file__).parent / "connectors" / "aiopslab_agent.py"


def parse_connector_output(text: str) -> list[dict[str, Any]]:
    """The connector prints one JSON line per problem: {pid, task, reply, results}."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                doc = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(doc, dict) and "pid" in doc:
                out.append(doc)
    return out
