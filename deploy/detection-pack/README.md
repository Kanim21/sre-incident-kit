# Detection pack

The data that tool 1 Detection checks. It holds:

- Kustomize components you can turn on one at a time;
- alert rules for the nine Phase 2 groups, with `promtool` unit tests;
- runbooks for those groups;
- a sample service with stable and canary versions;
- a kind lab;
- the patch set that connects your omni-obs platform without editing it by hand.

Everything here passes `sre-kit check deploy/detection-pack`.

```
base/                 Prometheus (v2.51.2) with two hooks: /etc/sre-kit/scrape.d and rules.d
components/           one directory per thing you can turn on (below)
overlays/lab/         the kind lab: base + every component except Thanos and Argo CD
kind/cluster.yaml     the kind cluster sre-kit-lab, ports bound to 127.0.0.1 only
lab/sre-kit-lab.yaml  sre-kit config for the lab
sample-service/       the sample service (Python, stdlib only) and its Dockerfile
runbooks/             one runbook per group; every alert's runbook_url points to one
omni-obs/             patches for omni-obs-platform, their proof, and verify.py
```

## Components

Each component is a Kustomize `Component`. List it under `components:` in an overlay to
turn it on. Each one adds its scrape job as one file in `/etc/sre-kit/scrape.d/`, and
alert-rules adds its rules as one file in `/etc/sre-kit/rules.d/`. Prometheus's
`scrape_config_files` and `rule_files` glob those directories. Prometheus allows a
wildcard only in the last path element, so each component mounts one file with `subPath`
into the shared directory. Turning a component on or off changes the ConfigMap's hashed
name, and that restarts Prometheus with the new set.

| component | what it adds | memory request / limit |
|---|---|---|
| `thanos-query-scrape` | scrape job `thanos-query` (the dead-alert fix) | none (one scrape job) |
| `argocd-metrics` | scrape of Argo CD's controller, server and repo-server | none |
| `cadvisor` | scrape of the kubelet's cAdvisor (container CPU, memory, OOM) | none |
| `kube-state-metrics` | kube-state-metrics v2.12.0 | 48Mi / 128Mi |
| `node-exporter` | node-exporter v1.8.1 (DaemonSet, one per node) | 24Mi / 64Mi |
| `blackbox` | blackbox exporter v0.25.0, probing Services annotated `sre-kit.io/probe: "true"` | 24Mi / 64Mi |
| `alertmanager` | Alertmanager v0.27.0, posting to `sre-kit serve` | 32Mi / 96Mi |
| `loki` | Loki 3.1.1 (single binary, filesystem) and Fluent Bit 3.1.9 | 128Mi / 384Mi + 32Mi / 96Mi |
| `tempo` | Tempo 2.5.0 and an OTel Collector 0.104.0 that receives the traces | 128Mi / 384Mi + 64Mi / 192Mi |
| `alert-rules` | the sre-kit alert rules | none |
| `sample-service` | sample stable, canary and load generator | 2 × 48Mi / 128Mi + 24Mi / 64Mi |
| (base) Prometheus | Prometheus v2.51.2, 6h retention | 256Mi / 512Mi |

The whole lab's limits come to about 2.2 GiB, and its requests to about 0.85 GiB. The kind
node itself (kubelet, etcd and the API server) uses about 600–700 MiB more. Give Docker at
least 4 GiB; on a laptop with 8 GiB, close other heavy apps while the lab runs. Every
image is pinned to a version, and every container has requests, limits and probes.

## Alert rules

`components/alert-rules/sre-kit-alerts.yaml` has rules for every Phase 2 group:

- errors
- latency
- traffic
- saturation
- canary
- telemetry
- logs and traces
- probes
- control plane

Every alert carries `service`, `severity` (`page` or `ticket`) and `runbook_url` labels.
The error-budget alerts assume a 99.9% availability SLO, and the latency alerts a 99%
target, matching tool 1's defaults. The tests run offline:

```sh
cd deploy/detection-pack/components/alert-rules
promtool check rules sre-kit-alerts.yaml
promtool test rules tests/*.test.yaml   # each group: firing cases with exact labels and text, and a healthy case
```

## The sample service

`sample-service/app.py` serves `GET /api/order`, `/healthz` and `/metrics` on port 8080.
Its metrics:

- `http_requests_total` (by code);
- `http_request_duration_seconds` (a histogram);
- `db_pool_in_use` and `db_pool_max`.

It writes one JSON log line per request and sends one OTLP/HTTP span per request. The
`SAMPLE_MODE` switch sets its behavior:

| mode | behavior |
|---|---|
| `normal` | healthy |
| `slow` | 1.5–2.5 s per request |
| `failing` | 40% of requests return 500, with error logs and error spans |
| `silent` | no metrics (503 on `/metrics`), no logs, no spans |
| `oom` | memory grows until the container limit kills it |

`sample-stable` and `sample-canary` are the two versions; `sample-load` sends 5 requests a
second.

## The kind lab

You run these; the kit never runs them for you. They work only on a kind cluster named
`sre-kit-lab`, through a kubeconfig of the kit's own at `<state-dir>/lab/kubeconfig`. Your
own kubeconfig and current context are never read or changed. Before any change, the kit
checks that:

- the cluster exists;
- the context is `kind-sre-kit-lab`;
- its API server is on 127.0.0.1;
- its only node is `sre-kit-lab-control-plane`.

Anything else is refused, including `--context` with any other name.

```sh
export SRE_KIT_WEBHOOK_TOKEN=...      # optional: lets Alertmanager post to `sre-kit serve`
sre-kit lab up                        # kind create, docker build, kind load, kubectl apply -k overlays/lab
sre-kit ui --config deploy/detection-pack/lab/sre-kit-lab.yaml
sre-kit lab break errors              # or latency, traffic, saturation, canary, telemetry, logs_traces, probes
sre-kit lab restore                   # re-apply the overlay, undoing the break
sre-kit lab prove                     # every signal in turn, recorded in Detection's coverage list
sre-kit lab down                      # kind delete cluster --name sre-kit-lab
```

`lab prove` does the following for each signal:

1. It checks that the signal's Detection tile is not firing, and not Unknown.
2. It breaks the signal.
3. It waits, up to `--fire-timeout` (900 s), for the tile to fire. It uses the same
   evaluation as the Detection dashboard.
4. It restores the overlay and waits for the tile to recover.

Only then does it record a proof (environment `kind-sre-kit-lab`, with the date and
timings), which the coverage list shows as "proven". A signal that never fired or never
recovered is reported and not recorded, and the command exits with 1. The lab has no Argo
CD, so control plane is reported as skipped and never shows as proven.

| signal | how `lab break` breaks it |
|---|---|
| errors, logs_traces | `SAMPLE_MODE=failing` on both versions |
| latency | `SAMPLE_MODE=slow` on both versions |
| traffic | `sample-load` scaled to 0 |
| saturation | `SAMPLE_MODE=oom` on both versions |
| canary | `SAMPLE_MODE=failing` on the canary only |
| telemetry | `SAMPLE_MODE=silent` on both versions |
| probes | both versions scaled to 0 |

## omni-obs-platform

See [omni-obs/README.md](omni-obs/README.md). Argo CD there has auto-sync and self-heal
on, so the changes are a patch series to merge through Git, never manual edits.
`omni-obs/verify.py` proves the dead-alert fix on a temporary clone.

## Known limits

- The Fluent Bit config is not validated offline: no Fluent Bit binary runs on macOS here.
  `sre-kit lab prove` (logs_traces) is the check for it.
- I have not run the lab end to end while building it, because the prompt reserves
  `lab up`/`break`/`down` for you. Its tests use a fake runner. These ran against the
  real binaries: the rule tests, `promtool check config` on the files the Prometheus pod
  mounts, Loki's `-verify-config`, Tempo's `-config.verify`, `otelcol-contrib validate` on
  both collector configs, the kustomize builds, and the omni-obs proof.
