# sre-incident-kit

A minimal CLI and FastAPI toolkit for the six stages of AI-assisted SRE incident handling:
**detect, triage, mitigate, learn, prevent, verify**.

Design rules:

- **All math is deterministic Python.** Spike ratios, saturation, canary divergence and
  change scoring never touch the LLM.
- **The LLM only summarizes.** A local model (Ollama `llama3.2` by default, or any
  OpenAI-compatible endpoint such as LiteLLM) receives a compact, pre-scored JSON evidence
  bundle, never raw time series. Its answer is validated: the culprit must be a real
  candidate, the failure class must be known, and the suggested command must be read-only.
  If the endpoint is down or the answer is invalid, a deterministic summary is used instead.
- **Nothing mutates by default.** Rollbacks are dry-run unless you pass `--execute` *and*
  answer `y` at an interactive `[y/N]` prompt. Only `argocd`/`kubectl` are allowed, with no
  shell, and every decision is logged into the incident JSON.
- **`--demo` runs everything on a laptop** using bundled fixtures, with no external services.

## Install

```bash
uv venv && uv pip install -e '.[dev]'      # or: python -m venv .venv && pip install -e '.[dev]'
source .venv/bin/activate
```

Requires Python 3.11+. Ollama is optional: `ollama pull llama3.2`.

### Run in Docker

One image holds the Incident Console with all seven tools (`Dockerfile`, `compose.yaml`).

```bash
export SRE_KIT_DASHBOARD_TOKEN=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
docker compose --profile demo up --build     # the demo on http://localhost:8000
docker compose --profile live up --build     # your systems: put sre-kit.yaml in ./config
```

Open http://localhost:8000 and log in with the token. Inside a container the console listens
on all addresses, so it always needs `SRE_KIT_DASHBOARD_TOKEN` and refuses to start without
it. Compose publishes the port on 127.0.0.1 only.

- **State** (incidents, postmortems, the demo's own database) is kept in the `sre-kit-state`
  volume at `/data`.
- **Config:** live mode reads `./config/sre-kit.yaml`. From inside the container your machine
  is `host.docker.internal`, so Prometheus on your Mac is `http://host.docker.internal:9090`
  and Ollama is `http://host.docker.internal:11434/v1`.
- **Secrets** are passed through by name from your shell (the list is in `compose.yaml`) and
  are never written into the image or the compose file.
- **Hardened:** the container runs as user 10001 with a read-only filesystem, no Linux
  capabilities and `no-new-privileges`; the base image is pinned by digest.
- **Without Docker Compose:**
  `docker build -t sre-incident-kit:0.1.0 .` then
  `docker run --rm -p 127.0.0.1:8000:8000 -e SRE_KIT_DASHBOARD_TOKEN -v sre-kit-state:/data sre-incident-kit:0.1.0 ui --demo --host 0.0.0.0`.
  Any other command works the same way, for example `... sre-incident-kit:0.1.0 check /scan`
  with your files mounted read-only at `/scan`.
- **Not in the image:** kubectl, helm, kind, docker, ssh and git. Run `lab`, `practice`,
  `host-check --ssh` and any fix that executes from your own machine. Inside the container
  they say what is missing and do nothing.

## 5-minute start

```bash
uv venv && uv pip install -e .        # 1 minute
.venv/bin/sre-kit ui --demo           # the Incident Console at http://localhost:8000
```

1. **Detection** (tool 1): press "Trigger a demo incident". The `checkout` service pages.
2. **Triage** (tool 2) has already run. It ranks the secret rotation first, with the evidence.
3. **Mitigation** (tool 3): preview the rollback and approve it. Demo mode only simulates it,
   then watches the symptom recover. The incident stays open until you resolve it in Detection.
4. **Learning** (tool 4): generate the postmortem draft, edit it, and save it.
5. **Prevention** (tool 5) shows what a scan of the sample manifests catches.
6. **Verification** (tool 6) replays failures through the kit's own code.
7. **Response** shows who is on call, the acknowledgment and the escalation.

Demo mode uses its own database, shows a DEMO banner on every page, and can never execute
anything. To run one tool alone: `sre-kit ui triage --demo` (ports 8001-8007).

## Demo: all six stages

```bash
sre-kit detect --demo        # 1. parse the 14.4x burn-rate webhook -> auto-triage -> save evidence
sre-kit triage --demo        # 2. show checks, ranked changes, and the LLM/deterministic analysis
sre-kit mitigate --demo      # 3. dry-run: prints `argocd app rollback checkout-secrets 40`
sre-kit postmortem --demo    # 4. writes postmortems/incident-20261117-checkout.md
sre-kit check --demo         # 5. scans fixtures/sample_manifests; exits 1 (bad_deployment.yaml)
sre-kit gameday              # 6. replays synthetic failures; prints a pass/fail scorecard
```

Add `--no-llm` to any of the first three commands to skip the model entirely.

The demo incident: `checkout` pages at 14:05Z with a 401/403 spike. The change store holds
five changes, including a feature flag that landed *closer* to the alert than the real
culprit (a secret rotation). The correlator ranks the secret first because of its signal
class, not just its timing.

State (`incidents/*.json`, `changes.db`) goes to `./.sre-kit` (override with `--state-dir`
or `SRE_KIT_HOME`).

## The stages

| Stage | Command | What it does |
|---|---|---|
| 1 Detect | `sre-kit detect`, `sre-kit serve` | Parses Alertmanager webhooks. Burn rate comes from the `burn_rate` label, an `NNx` token, or the window. `>= 14.4x` pages, `>= 6x` tickets. Triages page/ticket alerts automatically. |
| 2 Triage | `sre-kit triage` | Four checks: **(a)** 401/403 and 502/503 spikes vs a 15m baseline; **(b)** change markers from SQLite; **(c)** CPU/mem >= 95% of limit with RPS within +/-10%; **(d)** canary error > 3x stable. Score = `0.35*proximity + 0.50*class_match + 0.15*service_match`. |
| 3 Mitigate | `sre-kit mitigate [--execute]` | Maps the culprit to `argocd app rollback <app> <prev_id>`, `kubectl rollout undo deployment/<d> -n <ns> [--to-revision=N]`, or the rollback recorded with the change. |
| 4 Learn | `sre-kit postmortem` | Blameless Markdown with Timeline, Impact & Burn Rate, Contributing Factors, What Worked / What Didn't, and Action Items / ADR. `--llm-summary` adds a clearly labeled narrative. |
| 5 Prevent | `sre-kit check PATH` | Kubernetes workload basics, resilience and security, Terraform (parsed as HCL), and alert rules (PromQL, scraped jobs, runbooks, service labels). kube-linter, promtool, a Terraform scanner, Kustomize and Helm are used when installed. See [5 Prevention](#5-prevention). |
| 6 Verify | `sre-kit verify`, `sre-kit gameday` | Replays the four GameDay incidents, one break per signal group, four must-not-blame cases and five tool failures through the kit's own code. `sre-kit gameday` keeps its old four-scenario report. See [6 Verification](#6-verification). |

Incident windows: the alert's `startsAt` is T0. The incident window runs from T0-10m for
`--context-minutes` (15-30, default 20). The baseline is the 15 minutes before that.
Candidate changes must fall in `[T0-120m, T0]`.

## Connecting your systems

```bash
# metrics: Prometheus or Thanos Query
export SRE_KIT_PROMETHEUS_URL=http://thanos-query.monitoring:9090
export SRE_KIT_PROMETHEUS_TOKEN=...            # optional

# change markers -> SQLite
sre-kit changes sync --argocd-url https://argocd.example --argocd-app checkout=checkout   # SRE_KIT_ARGOCD_TOKEN
sre-kit changes sync --grafana-url http://grafana:3000                                     # SRE_KIT_GRAFANA_TOKEN
sre-kit changes import terraform-and-flag-changes.json
sre-kit changes list

sre-kit triage --alert alert.json
sre-kit mitigate --incident .sre-kit/incidents/INC-....json --execute
```

PromQL lives in `adapters/prometheus.py::DEFAULT_QUERIES`. `${service}` and
`${namespace}` get substituted. The canary check expects a `track="canary"|"stable"`
label. Change these queries to match your metric names. Grafana annotations need the
tags `change`, `service:<name>`, `kind:<deploy|secret|iam|config|ingress|terraform|feature_flag>`,
and optionally `source:<x>`, with an optional `Rollback: <cmd>` line in the text.

LLM settings: `SRE_KIT_LLM_BASE_URL` (default `http://localhost:11434/v1`),
`SRE_KIT_LLM_MODEL` (default `llama3.2`), `SRE_KIT_LLM_API_KEY`, `SRE_KIT_LLM_TIMEOUT`.

### Webhook receiver

```bash
SRE_KIT_WEBHOOK_TOKEN=change-me sre-kit serve --host 0.0.0.0 --port 8080   # add --demo to try it
curl -XPOST localhost:8080/webhook/alertmanager -H 'Authorization: Bearer change-me' \
     -H 'content-type: application/json' --data @fixtures/demo_alert.json
curl localhost:8080/incidents/INC-20261117-1405-checkout
```

Alertmanager receiver config:

```yaml
receivers:
  - name: sre-incident-kit
    webhook_configs:
      - url: http://sre-incident-kit:8080/webhook/alertmanager
        http_config: { authorization: { credentials: change-me } }
```

### CI guardrail (GitHub Actions)

```yaml
- run: pip install .                  # from a checkout of this repo (not published to PyPI)
- run: sre-kit check k8s/ --format github     # inline annotations; non-zero exit on critical
```

Use `--fail-on warning` to also block on warnings (for example, a missing CPU limit).

To fail only on findings a change **adds**, keep the JSON of a scan of the default branch
and compare against it:

```yaml
- run: git worktree add ../base origin/main && sre-kit check ../base --format json > base.json || true
- run: sre-kit check . --baseline base.json --new-only --format github
```

Findings are matched by a fingerprint of rule, file, object and reason, not line, so
moving code around doesn't make a finding "new". With `scan.paths` set in the config,
`check` refuses any folder outside those paths. `--no-tools` runs the built-in checks only.
`check` never changes the files it scans.

## Dashboards: the Incident Console

```bash
sre-kit ui --demo        # the Incident Console at http://localhost:8000, with practice data
sre-kit ui               # the same, live
```

The console has a menu with the six steps, numbered and in order, and Response below them:

| Menu | Address in the console | Alone (`sre-kit ui <tool>`) |
|---|---|---|
| 1 Detection | http://localhost:8000/detection | http://localhost:8001 |
| 2 Triage | http://localhost:8000/triage | http://localhost:8002 |
| 3 Mitigation | http://localhost:8000/mitigation | http://localhost:8003 |
| 4 Learning | http://localhost:8000/learning | http://localhost:8004 |
| 5 Prevention | http://localhost:8000/prevention | http://localhost:8005 |
| 6 Verification | http://localhost:8000/verification | http://localhost:8006 |
| Response | http://localhost:8000/response | http://localhost:8007 |

- `/` is the overview: one card per step showing its state, what needs attention and
  the next action, with open incidents below.
- Select an incident and it stays selected as you move through the steps, with its
  progress at the top of every page and a "Next" button.
- A tool that breaks shows an error on its own page only.
- Each tool also runs alone, for example `sre-kit ui detection --demo`.
- `--demo` uses practice data in its own database and can never execute anything.

Security:
- The console checks the Host and Origin headers, requires a CSRF token on every change,
  sends a strict Content Security Policy (no inline scripts), and limits request size.
- To listen beyond localhost, set `$SRE_KIT_DASHBOARD_TOKEN` (different from the webhook
  token) and pass `--host`. You'll then log in once with that token, for every tool.

### 2 Triage

Nine tiles, each answering one question from the data:

| Tile | What it shows |
|---|---|
| Symptom | What is failing: all nine signal groups, each fired, quiet or Unknown (with the reason) |
| Onset | When it started, estimated from the metrics (falls back to "assumed 10 min before the alert", marked Unknown) |
| Scope | Which services, clusters, endpoints, versions and pods are affected, and which are not |
| Changes | Changes ranked by proximity, failure class and service, with the full score breakdown; later changes listed apart |
| Dependencies | The configured `depends_on` and `called_by` services, and whether the fault starts here or elsewhere |
| Load and capacity | A traffic surge versus a fault |
| Logs and traces | New error patterns against the baseline, and example failed or slow traces |
| Past incidents | Similar earlier incidents and what fixed them |
| Verdict | Likely change, "No likely change found" or "Not enough data": evidence for and against, what couldn't be checked, and a read-only command to confirm it |

You can start triage in three ways: from an alert file (Alertmanager JSON), from a
Detection incident, or from just a service and a time. You can also:
- rule out a suspect and put it back;
- add a finding (supports, contradicts or context);
- add a change the kit didn't know about;
- rerun.

Findings are shown in the verdict, but they never change a score and are never sent to
the LLM. The summary is labeled **LLM** or **Template**.

From the command line:

```bash
sre-kit triage --demo --service checkout --at 2026-11-17T14:05Z
sre-kit triage --incident INC-... --rule-out chg-... --reason "rotation verified" --as sam
sre-kit triage --incident INC-... --finding "pods restarted at 13:58" --stance supports
```

Dependencies and scope labels go in the config:

```yaml
services:
  checkout: {namespace: shop, depends_on: [payments], called_by: [web]}
triage:
  scope_labels: {clusters: cluster, endpoints: route, versions: version, pods: pod}
```

### 3 Mitigation

Eight tiles for the selected incident:

| Tile | What it shows |
|---|---|
| Options | Roll back, Git revert, scale, canary abort, flag off, failover and "wait and watch", each with its reason, risk and expected effect, ranked safest first. One is marked recommended |
| Safety checks | Target exists, history exists, auto-sync and self-heal, database migrations since the target version, enough healthy replicas, another rollout in progress |
| Preview | The exact command, the cluster context, the current and target version, and a real server dry run where the command has one (`kubectl rollout undo` and `scale`) |
| Approval | Who approved, when, and why |
| Execution | Progress, output and exit code |
| Recovery | Watches the signals that fired for a set period: Recovered, Not recovered or Unknown. If not recovered, it offers the next option |
| Hand-off | Writes the action, its result and the recovery state to the incident timeline for the Response tool. This tool never sends messages |
| Audit log | Every preview, approval and execution, including refusals and failures. Append-only |

The flow is: preview, dry run, type the service name, execute, record.
- An approval expires after five minutes and works once.
- An approval is void if the target changed since the preview.
- Two tabs (or two processes) can't run the same target at once.
- Warnings and Unknown checks must be accepted explicitly when you approve.

Argo CD:
- Argo CD refuses a rollback while automated sync is on, and self-heal undoes a direct
  `kubectl` change.
- For those apps, the kit blocks the rollback or scale, recommends a **Git revert**, and
  says why.
- It never turns auto-sync or self-heal off.

Copy only:
- Terraform, feature-flag and failover actions are always copy-only. You do them
  yourself, then record what you did, and the kit watches recovery.
- For a Git revert, the kit can also open a **draft** pull request on a new `sre-kit/`
  branch. It does this only after you type the repository and branch and confirm that you
  read the diff.
- It never merges, approves or pushes to the default branch. It needs
  `services.<name>.git_repo` and `$SRE_KIT_GITHUB_TOKEN`.

Execution:
- Execution is off by default. See [Enabling execution safely](#enabling-execution-safely) below.
- Demo mode only simulates: nothing runs, and the draft PR goes to an in-process fake.
- The kit never closes an incident.

#### Enabling execution safely

```yaml
execution:
  enabled: true
  kube_context: kind-sre-kit-lab   # always passed as --context; never the current context
  approval_ttl_seconds: 300        # at most 300
  recovery_window_minutes: 5
argocd: {url: https://argocd.example, token_env: SRE_KIT_ARGOCD_TOKEN}
services:
  checkout: {git_repo: example-shop/checkout-deploy, failover: "1. ... 2. ..."}
```

### 4 Learning

Eight tiles for the postmortem of the selected incident:

| Tile | What it shows |
|---|---|
| Timeline | Alerts, changes, notes, mitigation runs and recovery, merged in time order. Add an entry, correct one or hide one. The original stays in the record |
| Impact | Measured duration, failed requests and error budget used, and your own description of customer impact. Values you enter are labeled as yours |
| Contributing factors | Two or more factors, each linked to its evidence in Triage or Mitigation. The kit writes "likely contributing change", never "root cause". Only you can write that |
| What went well and what didn't | Suggested from evidence. You edit and save the lists |
| Action items | Owner, due date, status and overdue warnings. Suggestions name this incident's change, signal or run. GitHub issue drafts are copy-only: the kit never files them |
| Decisions | ADR drafts numbered after the highest number in your ADR folder (`learning.adr_dir`). The kit only reads that folder |
| Document | Edit, save, version history, review state (draft, in review, approved) and Markdown export. Regenerating makes a new version. Your edited versions are never changed |
| Trends | Median and worst time to detect, acknowledge, mitigate and recover, repeat causes and open actions. Below `learning.min_trend_incidents` (default 5) it says there are too few incidents to draw a conclusion |

Anything the evidence doesn't support says **Needs your input**. Search covers the latest
version of every postmortem. "Write one by hand" starts a postmortem for an incident the
other tools never saw. It has no evidence, so you enter the times and impact yourself.

### 5 Prevention

Eight tiles over the folders listed in `scan.paths` (in demo: `fixtures/prevention_demo`):

| Tile | What it checks |
|---|---|
| Workload basics | Requests and limits, limits below requests, mutable image tags, readiness probes, liveness probes identical to readiness or too quick for a slow start, startup probes with no liveness probe, probe timeouts longer than their period, probe ports the container doesn't declare, zero timeouts |
| Resilience | A single replica, no PodDisruptionBudget, no spread across nodes, `Recreate` rollouts and rolling updates that can take every replica down or never progress |
| Security | Privileged containers, host network/PID/IPC, hostPath and hostPort, running as root, privilege escalation, dangerous capabilities, plain-text secrets (values are never shown), broad RBAC |
| Terraform | Network rules open to `0.0.0.0/0` or `::/0`, deletion protection off, no final snapshot, unencrypted storage. Files are parsed as HCL (blocks, heredocs, comments, lists), not line by line |
| Alerts and SLOs | Invalid PromQL, queries for `job`s no scrape config in the folder defines, missing `runbook_url` or service label, runbook links to files that don't exist |
| Risky change | Compare two Git versions (branch, tag or commit) of an allowed repository: timeouts, limits, secrets, ingress and migrations that changed. Read-only; commit messages aren't read |
| Lessons | Each postmortem action item and the check that now prevents a repeat (suggested from its words; you choose), and actions with no check |
| History | Findings over time, new against the previous scan, fixed, suppressions (reason and end date, at most a year) and `ignore-check.sre-kit/<rule>` annotations with their reasons |

Every finding has a stable rule ID, file, line, reason and suggested fix. When installed,
`kustomize` and `helm` render overlays and charts (remote bases are never fetched), and
kube-linter, promtool and the first of tfsec, Trivy or Checkov add their findings; a
duplicate of a built-in finding adds its name to that finding instead of a second row.
A tool that is missing or fails shows **Unknown** with the reason, never a pass. The tools
run with no shell, a temporary home, `KUBECONFIG=/dev/null`, a timeout and capped output.
Set `scan.external_tools: false` to use the built-in checks only.

To except one object on purpose, annotate it with the reason:
`ignore-check.sre-kit/single-replica: "batch worker; one is enough"`. An empty reason
doesn't count.

### 6 Verification

Ten tiles. Every result says where it came from: **Replay** (synthetic or recorded data run
through the kit's own code) or **Live lab** (the `sre-kit-lab` kind cluster). A replay pass
proves the tool's logic, not that a real system would survive.

| Tile | What it does | Source |
|---|---|---|
| Logic replay | The four GameDay incidents, plus one break per signal group (all nine) | Replay |
| Must not blame | A traffic surge with no bad change, an unrelated deploy, healthy metrics, a change made after the alert started: no change may be named | Replay |
| Tool failures | Prometheus down and missing metrics (Unknown with the reason, never healthy), a webhook delivered three times (one incident), the LLM offline (same ranking, says so), hostile alert text (kept as data, no command from it) | Replay |
| Live detection | Times how long each signal takes to fire after a break. You run `sre-kit lab prove` | Live lab |
| Recovery | Breaks a signal with a bad rollout, runs Stage 3's rollback after you confirm, and times the recovery. You run `sre-kit lab recover <signal>` (errors, latency, saturation, canary, telemetry, logs_traces) | Live lab |
| Alert path | Sends one alert labeled `sre_kit_test=<id>` through your Alertmanager, waits for it to become an incident, then resolves the alert. The incident is never closed for you | Live system (simulated in demo) |
| Past incidents | Saves a triaged incident (alert, changes, metrics) as a scenario with the change you say really caused it, replays it, and links its postmortem | Replay (recorded incident) |
| Drills | Timed practice for one person: the alert, the changes in time order (as change-1, change-2...) and the metrics, never the answer. Record the diagnosis, then see the score: cause 50, failure class 30, time 20 (full under 10 minutes, half under 20) | Practice |
| Practice targets | `sre-kit practice run` results grouped by target (lab, otel-demo, chaos-mesh, killercoda, ...): version, fault, blind or not, time to detect, what Triage said, the true cause, recovered, pass or **miss**, and better or worse than the previous run of the same fault | Practice |
| Scorecard | Pass, fail and time per run against the case's previous run of the same kind. A regression is a case that passed and now fails, or is 1.5x and at least 1 s slower | Both, labelled |

```bash
sre-kit verify                          # every replay suite; exit 1 on any failure
sre-kit verify --suite must-not-blame   # one suite (replay, must-not-blame, tool-failures, past)
sre-kit verify alert-path               # asks you to type "send test alert"; --demo simulates it
sre-kit lab prove                       # you run this, against sre-kit-lab only
sre-kit lab recover errors              # you run this, against sre-kit-lab only; asks "roll back"
```

The alert path needs `verification.alertmanager.url` (and `token_env` if your
Alertmanager wants a token). The test alert is a real alert: if your routes page on any
alert for that service, it will page someone. It is sent only after you type the phrase,
and never in demo mode. While a drill is open, every result that would give its answer away
is hidden everywhere on the page, including the cases built from the same scenario.

### Response

On-call, paging, Slack and Teams, and the status page: the jobs platforms like incident.io do.
Nine tiles:

| Tile | What it shows |
|---|---|
| Active incidents | Severity, lead, roles, state, when the next update is due and how long it has been open |
| On-call | Who is on call now and next for each rotation, in its time zone (daylight saving included), overrides and swaps, and gaps in cover for the next 7 days. A rotation with set hours is empty outside them on purpose; that shows as "Planned" |
| Paging | The escalation steps and who each reaches now; acknowledge, escalate and page again. Every attempt shows **Sent**, **Delivered**, **Failed** or **Unknown** |
| Slack and Teams | Create or link the incident channel, invite responders, and record chosen messages on the timeline |
| Roles and tasks | Incident lead, communications and operations, each with a checklist, and hand-over notes |
| Updates | Drafts for responders, managers and customers, and when the next update is due |
| Status page | Components, current incidents, maintenance and history, public and internal |
| Follow-ups | Open actions from the Learning tool, with owners and due dates |
| Delivery health | The last success, failure and test of each channel, the heartbeat, failed pages and queued or failed messages, with retry |

```bash
sre-kit response run                 # the paging loop and Slack, without the dashboards
sre-kit response oncall              # who is on call now and next, and gaps
sre-kit response ack INC-... --by "Your Name"
sre-kit response test-page --channel ntfy --to alice   # one message labeled [TEST]; asks first
sre-kit response status-page --out site/               # the static status site
```

The console (`sre-kit ui`) runs the paging loop in the background too. Only one running copy
pages at a time: they share a lease in the database, and each page is recorded before it is
sent, so two copies never send the same page. Set `SRE_KIT_RESPONSE_WORKER=off` to run a copy
that never pages.

**Paging.** Providers sit behind one interface: ntfy (push), email (SMTP), and Twilio for SMS
and voice. Set `response.handoff: pagerduty` to let PagerDuty run the escalation instead; the
kit then sends one trigger per incident and forwards acknowledgments and resolves.

- Only `page`-severity incidents page by default (`response.page_severities`). A person can
  page anyway for any incident.
- Repeated alerts join the open incident, so one incident has one escalation. Past
  `max_pages_per_hour`, pages wait a minute and the escalation says why.
- **Sent is not seen.** The kit keeps escalating, and starts again from step 1 after the last
  step, until someone acknowledges: in the dashboard, with `/incident ack` in Slack, or with
  `sre-kit response ack`. If every page in a step fails, the next step starts at once.
- Escalation timers are stored in the database and resume after a restart. A page that was
  being sent when the process stopped is marked Unknown and is not sent again.
- If the system clock moves back, the current wait restarts. If it jumps forward, one step
  fires per pass (every 10 s), never all at once.

**Paging needs an always-on server.** A laptop that sleeps misses pages. Run the kit on a
small server or in a cluster, and **not in the cluster it watches**: if that cluster is down,
so is the pager. Build the image from the `Dockerfile` at the repository root
([Run in Docker](#run-in-docker)); `deploy/response/` has Kubernetes manifests that pass
`sre-kit check`. They run one replica with `Recreate`, because the state
is one SQLite file; the two warnings this causes are excepted in the manifest with the
reason. Secrets come from a Secret (`secret.example.yaml` lists them), config from a
ConfigMap.

**Heartbeat.** Set `SRE_KIT_HEARTBEAT_URL` to a ping URL from an outside monitor (for example
healthchecks.io or an uptime checker). The paging copy pings it every minute; if the pings
stop, that monitor alerts you. Without it, the status line and Delivery health warn that
nothing outside the kit will notice if it stops.

**Slack.** Socket Mode, so no public address is needed. Install the extra
(`pip install 'sre-incident-kit[slack]'`), create a Slack app with Socket Mode on, and give it:

| Token | Environment variable | Scopes |
|---|---|---|
| Bot | `SRE_KIT_SLACK_BOT_TOKEN` (xoxb-) | `commands`, `chat:write`, `channels:manage`, `channels:read` |
| App | `SRE_KIT_SLACK_APP_TOKEN` (xapp-) | `connections:write` |

Add the `/incident` slash command, and optionally a message shortcut, to record a message on
the timeline. Commands: `declare <service> <page|ticket|info> <title>`, `status`, `ack`,
`severity <level>`, `lead <@user>`, `update <text>`, `resolve`. In an incident channel the
incident id can be left out. Every command checks the user against
`response.slack.allowed_users`, and the channel against `allowed_channels` or the incident
channels the kit made or linked. Refusals are audited. Chat text is untrusted: it is stored
and shown as text, never run. **Nothing that changes a live system is approved from chat.**
Words like rollback, restart or scale get a link to the Mitigation tool, where the full
confirmation applies. If Slack is down, the incident goes on and messages queue. They are
retried with backoff and marked failed after 8 tries, with a Retry button.

**Teams** sends outgoing notifications only, through a Workflows webhook
(`SRE_KIT_TEAMS_WEBHOOK_URL`). The Teams version can't take commands, acknowledge, create
channels, invite people or record messages. Use Slack, the dashboard or the CLI for those.

**Status page.** `sre-kit response status-page` (or "Build the site now") writes a static site
with an RSS feed, in `public/` and `internal/`. Host `public/` somewhere separate, such as
GitHub Pages, so it stays up when your systems are down. The pages have no scripts and a strict
Content Security Policy.

- **Public updates are never automatic.** "Check the text" removes internal hostnames, IP
  addresses, pod names, people's names, secrets and suspected causes, and flags doubtful
  items: numbers, links, technical terms and words with legal weight. You then see the exact
  text, and approve that text under your name; any change means checking it again. Flagged
  items need a tick to accept.
- With nothing approved the public page says "No known issues" and when it was built. It
  never says "all systems operational".
- Internal updates can be automatic: set `response.status_page.internal_auto: true`.

**Testing and demo.** The tests use fake providers only. `sre-kit response test-page` sends one
message labeled `[TEST]`, only when you run it, after you confirm. In demo mode every page,
message and heartbeat is simulated, and nothing leaves the machine.

## Detection pack and the kind lab

`deploy/detection-pack/` holds the data that Detection checks. It has:

- Kustomize components you turn on one at a time: Thanos Query scrape,
  kube-state-metrics, node-exporter, cAdvisor, Argo CD metrics, blackbox, Alertmanager,
  Loki with Fluent Bit, and Tempo;
- alert rules for all nine groups, with `promtool` tests and runbooks;
- a sample service with stable and canary versions;
- the patches for omni-obs-platform.

See [deploy/detection-pack/README.md](deploy/detection-pack/README.md) for the memory each
component needs, and [deploy/detection-pack/omni-obs/README.md](deploy/detection-pack/omni-obs/README.md)
for how the omni-obs changes go through Git (Argo CD's auto-sync and self-heal stay on).

```bash
sre-kit lab up            # kind cluster sre-kit-lab only; any other context is refused
sre-kit lab break errors  # latency, traffic, saturation, canary, telemetry, logs_traces, probes
sre-kit lab restore
sre-kit lab prove         # break each signal, check its tile fires, restore, record the proof
sre-kit lab down
```

The lab commands use a kubeconfig of their own under the state directory, so your own
kubeconfig and current context are never touched.

## Practice on other platforms

One command tries the kit on ten targets. Results show up in tool 6, Verification, under
**Practice targets**, grouped by target, with misses shown as clearly as passes.

```bash
sre-kit practice list               # the targets, where each runs, which tools it supports
sre-kit practice check otel-demo    # read-only: memory, disk, access and software vs. need
sre-kit practice up otel-demo       # only if check says it fits
sre-kit practice run otel-demo --all            # every fault, with and without a change record
sre-kit practice run chaos-mesh --blind         # random fault, revealed after Triage answers
sre-kit practice down otel-demo
```

| Target | Where | Tools |
|---|---|---|
| `lab` | kind on this Mac | All |
| `otel-demo` | kind (6 GB of Docker memory; `--small` needs 4 GB) | 1, 2, 4, 6 |
| `chaos-mesh` | kind | 1, 2, 3, 6 |
| `killercoda` | Browser, 1-node 4 GB Kubernetes | 1, 2, 3, 5, 6 |
| `iximiuz` | Browser (its 3-node playgrounds are refused) | 1, 2, 3, 5, 6 |
| `linux-vm` | A VM over your SSH setup | 2, by host check |
| `sadservers` | Browser, pasted host check | 2 |
| `kodekloud` | Browser | Small lab if its cluster passes, else host check |
| `aiopslab` | Its own kind cluster | 1, 2, 3 (detection and localization tasks) |
| `itbench` | — | Impractical: see `sre-kit practice check itbench` |

`up`, `run` and `down` change only clusters the kit created (`sre-kit-lab`,
`sre-kit-aiopslab`) or a cluster you name with `--context` and confirm by typing
`disposable cluster`. That cluster may have at most two nodes and no namespaces besides the
defaults and the kit's own. Chaos Mesh experiments last at most 5 minutes and are deleted
even if the run is interrupted.

### Killercoda

Open a Kubernetes playground on Killercoda and paste one line into its terminal:

```bash
curl -fsSL https://raw.githubusercontent.com/Kanim21/sre-incident-kit/main/killercoda/start.sh | bash
```

It installs the kit, sets up the small lab, starts the webhook receiver and the console, and
prints the address and the login token. Then `kit-break errors` breaks the sample service and
`kit-restore` puts it back.

By hand:

```bash
kubectl config current-context        # the name to pass below
sre-kit lab up --profile killercoda --context <that context>
export SRE_KIT_DASHBOARD_TOKEN=...   # required: Killercoda's port URLs have no password
sre-kit ui --config deploy/detection-pack/lab/sre-kit-killercoda.yaml --host 0.0.0.0 \
  --allow-host "$(sed 's/PORT/8000/g' /etc/killercoda/host)"
sre-kit export --out kit.json        # sessions end after an hour; import it on your Mac
```

On your Mac: `sre-kit import kit.json`. Import never overwrites existing data, and it
refuses a file it has already imported.

The small lab runs the sample service, Prometheus, kube-state-metrics and Alertmanager in
under 2 GB. Logs, traces and the LLM show "Not connected". `--allow-host` takes one exact
host name. Wildcards are refused.

[killercoda/](killercoda/README.md) holds three original scenarios in Killercoda's format:
a bad deploy, slow responses that still return 200, and a traffic blackhole.

### Single Linux hosts (linux-vm, SadServers)

```bash
sre-kit host-check --print-script        # a short read-only sh script to paste; prints JSON
sre-kit host-check --import out.json     # what looks abnormal, and the next command to run
sre-kit host-check --ssh myvm            # the same over your SSH setup (BatchMode)
sre-kit practice run linux-vm --host myvm --fault full-disk   # also no-inodes, failed-service,
                                                              # port-conflict, runaway-process
```

Triage has a paste box for the same JSON. It lists what looks abnormal and the next command
to run. It never claims a cause or a fix.

The VM faults need passwordless sudo, and each has an undo step that always runs.

For SadServers, record your own verdict:

```bash
sre-kit practice run sadservers --import out.json --scenario NAME --found
```

Use `--missed` instead of `--found` if Triage didn't find it. The kit never stores
SadServers solutions.

### AIOpsLab

```bash
sre-kit practice up aiopslab --aiopslab-dir ~/AIOpsLab
sre-kit practice run aiopslab --aiopslab-dir ~/AIOpsLab --kit-config my.yaml --problem <id>
```

`up` creates the kind cluster `sre-kit-aiopslab` with its own kubeconfig. AIOpsLab must be
at the pinned commit (576c3f0). Scores are AIOpsLab's own, reported with the version, the
tasks tried, and the tasks skipped with the reason.

## Known limits

- **Nothing here has been run against a real cluster.** The kind lab (`sre-kit lab up`,
  `break`, `prove`, `recover`), the Verification alert path and every practice target were
  tested only with fake runners and fake HTTP servers.
- **Practice targets:**
  - ITBench is impractical: its output format is undocumented, it needs an LLM-judge
    credential, and its minimum is 16 GB of memory and 8 CPUs.
  - iximiuz's built-in Kubernetes playgrounds have three nodes, so the small lab refuses them.
  - AIOpsLab scores have never been obtained here.
  - The facts the documentation didn't settle are listed in
    [DECISIONS.md](DECISIONS.md#phase-11-practice-targets).
- **The Killercoda scenarios** were checked locally (shell syntax, YAML, file references),
  not run on Killercoda.
- **Unvalidated parts:**
  - Fluent Bit's config hasn't been validated by Fluent Bit itself.
  - No Terraform scanner is installed here, so only the built-in Terraform checks ran.
  - `promtool` checks rule syntax and runs the unit tests, but it doesn't type-check PromQL
    against real metrics.
- **The LLM only explains.** With no model running, the deterministic summary is used. Live
  adapters (Prometheus, Loki, Tempo, Jaeger, OpenSearch, Argo CD, GitHub, Slack, Teams,
  PagerDuty) are tested against mocks only.
- **The Docker image hasn't been built here** (Docker wasn't running). Its install and start
  steps were checked outside Docker, and the files are checked by tests.
- **One flaky failure** was seen once, under load, in Phase 10. It hasn't been reproduced
  since.

## Tests

```bash
pytest
```

The tests point the LLM at a closed port, so they never depend on a running model.
`tests/test_correlator.py` also checks the LLM path with a mocked endpoint: an invented
culprit gets rejected, and a mutating verification command gets replaced.
