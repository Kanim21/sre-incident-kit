"""The practice targets, in the order they were built, with pinned versions and sources.

Versions and figures come from each project's own documentation (see DECISIONS.md).
Where a project states no figure, the target says so instead of inventing one.
"""

from __future__ import annotations

from dataclasses import dataclass, field

TOOL_NAMES = {1: "Detection", 2: "Triage", 3: "Mitigation", 4: "Learning", 5: "Prevention", 6: "Verification"}
GIB = 1024**3

#: kit allowance for the kind node itself (API server, etcd, kubelet, CoreDNS); kind states no figure
KIND_NODE_ALLOWANCE = 1 * GIB


@dataclass(frozen=True)
class Target:
    name: str
    where: str
    #: kind (the kit's own kind cluster), kind-own (a separate kit-made kind cluster),
    #: disposable (an existing throwaway cluster), ssh (a VM), paste (a terminal in a browser)
    access: str
    #: tools the plan says should work there
    tools: tuple[int, ...]
    version: str
    sources: tuple[str, ...]
    #: memory the project asks for (bytes) on top of what is already used; None = not stated
    memory: int | None = None
    memory_source: str = ""
    #: a smaller profile, if the project supports one: (name, bytes, source)
    small: tuple[str, int, str] | None = None
    software: tuple[str, ...] = ()
    #: needs the kind lab (sre-kit-lab) up first
    needs_lab: bool = False
    notes: str = ""
    #: why this target cannot be done here (then check, up and run say so and stop)
    impractical: str | None = None
    extra: dict[str, str] = field(default_factory=dict)

    def tool_text(self, tools: tuple[int, ...] | None = None) -> str:
        t = self.tools if tools is None else tools
        return ", ".join(f"{n} {TOOL_NAMES[n]}" for n in t) or "none"


BUILD_ORDER = ("lab", "otel-demo", "chaos-mesh", "killercoda", "iximiuz", "linux-vm", "sadservers", "kodekloud",
               "aiopslab", "itbench")

OTEL_CHART = "0.43.1"
OTEL_APP = "3.2.0"
CHAOS_MESH = "2.8.10"
AIOPSLAB_COMMIT = "576c3f0"

TARGETS: dict[str, Target] = {t.name: t for t in (
    Target("lab", "kind on this Mac", "kind", (1, 2, 3, 4, 5, 6), "sre-kit-lab (this kit)",
           ("deploy/detection-pack/overlays/lab",),
           software=("docker", "kind", "kubectl"),
           notes="Memory need = the overlay's memory limits plus an allowance for the kind node itself."),
    Target("otel-demo", "kind on this Mac", "kind", (1, 2, 4, 6),
           f"OpenTelemetry Demo {OTEL_APP} (Helm chart opentelemetry-demo {OTEL_CHART})",
           ("https://opentelemetry.io/docs/demo/kubernetes-deployment/",
            "https://opentelemetry.io/docs/demo/feature-flags/",
            "https://github.com/open-telemetry/opentelemetry-helm-charts/tree/main/charts/opentelemetry-demo"),
           memory=6 * GIB, memory_source="the demo's Kubernetes page: 6 GB of free RAM for the application",
           small=("small", 4 * GIB, "the Helm page's ~4 GB figure; OpenSearch, Grafana, accounting and "
                  "fraud-detection turned off (each component has components.<name>.enabled)"),
           software=("docker", "kind", "kubectl", "helm"), needs_lab=True,
           notes="Installed into the kit's own kind cluster sre-kit-lab, namespace otel-demo."),
    Target("chaos-mesh", "kind on this Mac", "kind", (1, 2, 3, 6), f"Chaos Mesh {CHAOS_MESH}",
           ("https://chaos-mesh.org/docs/production-installation-using-helm/",
            "https://chaos-mesh.org/docs/simulate-pod-chaos-on-kubernetes/",
            "https://chaos-mesh.org/docs/simulate-network-chaos-on-kubernetes/",
            "https://chaos-mesh.org/docs/simulate-heavy-stress-on-kubernetes/",
            "https://chaos-mesh.org/docs/simulate-io-chaos-on-kubernetes/",
            "https://chaos-mesh.org/docs/simulate-dns-chaos-on-kubernetes/"),
           memory=None, memory_source="Chaos Mesh's documentation states no memory requirement",
           software=("docker", "kind", "kubectl", "helm"), needs_lab=True,
           notes="Experiments target the lab's sample service; every one has a duration and is deleted afterwards."),
    Target("killercoda", "Browser", "disposable", (1, 2, 3, 5, 6), "Killercoda kubernetes-kubeadm-1node",
           ("https://killercoda.com/creators", "https://github.com/killercoda/scenario-examples"),
           memory=2 * GIB, memory_source="the plan's 2 GB cap for the small lab (the environment has 4 GB)",
           software=("kubectl",),
           notes="Run inside the Killercoda terminal: sre-kit lab up --profile killercoda --context <ctx>."),
    Target("iximiuz", "Browser", "disposable", (1, 2, 3, 5, 6), "iximiuz Labs playground",
           ("https://labs.iximiuz.com/playgrounds", "https://labs.iximiuz.com/docs"),
           memory=2 * GIB, memory_source="the plan's 2 GB cap for the small lab",
           software=("kubectl",),
           notes="The built-in Kubernetes playgrounds have three nodes, which the small lab refuses; a "
                 "playground with one or two nodes works."),
    Target("linux-vm", "A virtual machine on this Mac", "ssh", (2,), "any Linux with a POSIX shell",
           ("docs: sre-kit host-check --print-script",), software=("ssh",),
           notes="host-check runs over your existing SSH setup, read-only; five practice faults have undo steps."),
    Target("sadservers", "Browser", "paste", (2,), "SadServers scenario (Debian)",
           ("https://sadservers.com/", "https://docs.sadservers.com/"),
           notes="Nothing is installed. Paste the host-check script, then import its JSON into Triage. "
                 "Solutions are never stored or published."),
    Target("kodekloud", "Browser", "disposable", (1, 2, 3, 5, 6), "Kubernetes single-node playground",
           ("https://kodekloud.com/playgrounds/playground-kubernetes-single-node-latest",),
           memory=2 * GIB, memory_source="the plan's 2 GB cap for the small lab", software=("kubectl",),
           notes="Whatever check finds: the small lab if the cluster passes, else the pasted host check."),
    Target("aiopslab", "kind on this Mac or a larger server", "kind-own", (1, 2, 3),
           f"AIOpsLab commit {AIOPSLAB_COMMIT} (no releases)",
           ("https://github.com/microsoft/AIOpsLab",
            "https://github.com/microsoft/AIOpsLab/blob/main/clients/README.md"),
           memory=None, memory_source="AIOpsLab's README states no memory requirement",
           software=("docker", "kind", "kubectl", "helm", "git", "python3"),
           notes="A separate kind cluster sre-kit-aiopslab from AIOpsLab's own kind config; detection and "
                 "localization tasks only (analysis needs values the docs don't list; mitigation would "
                 "need the kit to change the cluster)."),
    Target("itbench", "kind on this Mac or a larger server", "kind-own", (2, 3), "ITBench (no releases)",
           ("https://github.com/itbench-hub/ITBench", "https://github.com/itbench-hub/ITBench-SRE-Agent"),
           memory=16 * GIB, memory_source="ITBench's minimum: 8 CPU, 16 GB memory, 50 GB disk",
           software=("docker", "kind", "kubectl", "helm"),
           impractical=("ITBench's agent output format (agent_output.json) is not documented (it lives in the "
                        "evaluator prompts), its scoring is an LLM judge that needs a judge model credential "
                        "(JUDGE_BASE_URL, API key, model), and its minimum is 16 GB memory and 8 CPUs, "
                        "twice this Mac. A connector would have to guess the format, so none is shipped.")),
)}
assert tuple(TARGETS) == BUILD_ORDER
