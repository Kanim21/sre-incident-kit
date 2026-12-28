# Upgrade `sre-incident-kit`: seven incident response tools, safe for real use

This folder already holds a working CLI and FastAPI kit covering all six stages, with 49 passing tests. **Extend it. Do not rebuild it or rename its modules.** I will use this for real incidents, so live mode is the product. Demo mode is for practice.

## The shape: one dashboard, with numbered tools inside

`sre-kit ui [--demo]` opens **one dashboard at `http://localhost:8000`, called Incident Console**. A menu on the left holds the six steps, always in this order and always numbered:

| Menu | Address | Question it answers |
|---|---|---|
| 1 Detection | `/detection` | Is something wrong, and how urgent is it? |
| 2 Triage | `/triage` | What is failing, where, since when, and what changed? |
| 3 Mitigation | `/mitigation` | How do we stop the harm safely? |
| 4 Learning | `/learning` | What happened, and what will we change? |
| 5 Prevention | `/prevention` | What can we catch before it ships? |
| 6 Verification | `/verification` | Would we really catch and fix it next time? |

Response (`/response`) sits below them, separate and without a number, because it coordinates people across every step.

**The console**
- Each tool stays a complete, separate tool with its own full page, tiles and code. The console joins them with one menu, one sign-in, one status line and one database. Don't squeeze several tools onto one page.
- `/` is a short overview: six numbered cards in order, each showing its state, what needs attention and its next action, with open incidents below. Clicking a card opens that tool.
- The menu shows a count beside each tool that needs attention. On a phone it becomes a bar I can open.
- When I pick an incident, it stays selected as I move from 1 to 6. Its progress shows at the top, and "Next: Triage" moves it along. I can open any tool at any time.
- If one tool fails, only its page shows an error. The menu and the other tools keep working.
- Tools that aren't built yet appear in the menu as "Not built yet" and can't be clicked.
- `sre-kit ui <tool>` still runs one tool alone on its own port (8001 to 8007), for testing or a small machine. Each tool must still be useful when the others are off.

**Fitting this to what is already built**
- Keep the per-tool apps, the shared page styles and the `TOOLS` list. Mount each app under its address inside one console app. Page, script and API addresses must work both under the console and standalone, so replace fixed paths such as `/static/...` with ones that respect where the app is mounted.
- Use one session, one CSRF scheme and one access token for the whole console. Background polling runs once, not once per tool.
- "Open in Triage" links stay inside the console when it is running.

**Every tool page**
- The same layout: a status line, a board of area tiles visible together without scrolling at 1440 by 900 with the menu open, a detail area below, and a coverage list. The tool's number and name are the main heading.
- Clicking a tile expands it in place. Each tile has exactly one state, with text and an icon. Detection uses Firing, Warning, Healthy, Unknown or Not connected. The others use Ready, Needs attention, Done, Unknown or Not connected.
- The coverage list shows each capability as built, connected and proven, with the date it was proven. Never mark something as covered just because its code exists.
- Keep one repository and one Python package. Incidents pass between tools through the shared SQLite database.

## How to work

- If you already started on an earlier version of this document, keep all finished work that still fits. The per-tool dashboards stay; they now also run inside one console.

- Read all of `src/`, `tests/` and `README.md` first.
- If this isn't a git repository, run `git init`, check that `.gitignore` covers `.venv` and `.sre-kit`, and commit the current state before changing anything.
- Follow the phases below. After each one, run all tests, fix failures and commit locally. Then continue without waiting for me.
- Keep the existing CLI commands working. Change an existing test only when this document changes the behavior it checks, and say so in the commit message.
- Never push, never contact a live cluster, and never run a real mutation while building or testing.
- Stop and ask only if requirements conflict or you need a credential. Otherwise pick the simpler option and record it in `DECISIONS.md`.
- No stubs, TODOs or buttons that do nothing. If something can't be finished, tell me.

## Rules that always apply

1. Detection, scoring and ranking stay in Python or PromQL. The LLM only explains evidence that has already been scored. It never changes a ranking and never chooses a command to execute.
2. Alert text, labels, annotations and commit messages are untrusted. Never treat them as instructions, commands or HTML.
3. Execution is off by default and always needs a fresh human confirmation.
4. **Unknown is not healthy.** Missing data is shown as "Unknown" with the reason, never as green or "quiet".
5. Demo mode uses its own database, shows a permanent DEMO banner and can never execute anything.

## Phase 1: Fix what would fail in a real incident

I reproduced each of these against the current code. For each one, write a failing test first, then fix it.

1. **A repeated webhook erases the mitigation log.** Alertmanager resends firing alerts. `handle_webhook` triages again and overwrites the incident JSON, so recorded mitigations disappear. Deduplicate by fingerprint. Repeats update the incident and never destroy history.
2. **An incident is lost when Prometheus is down.** `triage` raises, the error is only logged and nothing is saved. Save the incident as soon as the webhook arrives, then triage. If triage fails, keep the incident with status "Triage incomplete", the reason and a retry.
3. **Missing metrics count as quiet.** With no metrics at all, `llm_view()` lists every check under `signals_quiet`. Give `SignalReport` three states: fired, quiet and unknown.
4. **It names a culprit with no evidence.** With no signal fired, it still picks the nearest change, and `mitigate` offers to roll it back. Require a fired signal, a matching change type and a minimum score. Otherwise the result is "No likely change found", with no suggested rollback.
5. **New errors are missed when there is no baseline series.** Prometheus returns nothing for a status code that has never occurred, so the first 401 spike reports "no data" and doesn't fire. If total traffic was present in that window, treat the missing error series as zero. If traffic is missing too, it is unknown.
6. **Destructive commands pass validation.** `validate_command` accepts `kubectl delete ns prod`, `argocd app delete checkout` and scaling to zero, and rollback text can arrive from a Grafana annotation. Allow only exact forms: `argocd app rollback <app> <id>`, `kubectl rollout undo deployment/<name> -n <ns> [--to-revision=N]`, `kubectl argo rollouts abort <name> -n <ns>`, and `kubectl scale` within configured limits. Names must match the config. Any other recorded command is display-only.
7. **Alerts without a service label are silently dropped.** My omni-obs alerts carry `slo` and `severity` but no `service`, so they produce no incident. Support a configured mapping from any label, such as `slo`, to a service. Alerts that still don't match become an "Unmapped" incident.
8. **`resolved` alerts are ignored.** Record them on the timeline and mark the alert as cleared. A person still closes the incident.
9. **The webhook can run open to the network.** The README shows `--host 0.0.0.0`, but the token is optional. Refuse to bind beyond localhost unless a token is set.
10. **Critical alerts mentioning "3x" are skipped.** `parse_burn_rate` treats any "NNx" text in an alert name or summary as a burn rate, so the alert is classed as info. Only read a burn rate from text for alerts identified as burn-rate alerts, and never let it lower the alert's own severity label.
11. **Regenerating a postmortem erases my edits.** `write_postmortem` overwrites the file. Two incidents on one service on the same day also share one filename, so the second replaces the first.
12. **Incident duration is wrong.** The postmortem ends the incident when the rollback command ran, not when the service recovered. Its error budget figure uses the alert's burn rate, not the measured errors. Use measured values, or say "Needs your input".
13. **Every ADR is numbered 0001.** Use the next free number in the ADR folder.
14. **The scanner misses alert rules inside a ConfigMap.** My omni-obs rules are stored that way with no `runbook_url`, yet the scan reports no findings. Parse YAML embedded in ConfigMaps.
15. **GameDay has no "nothing to blame" case.** Given healthy metrics and one unrelated flag change, triage still ranks that flag first. Add negative scenarios and make them pass.

Also:
- Respect the `severity` label on an incoming alert when it has one, and keep the computed burn-rate class beside it.
- By default, page at 14.4x (1h and 5m) and 6x (6h and 30m), and open a ticket at 1x (3d and 6h), as in Google's SRE Workbook. Make this configurable. My omni-obs rules deliberately label 6x as a ticket, and that label must win.

## Phase 2: Storage, configuration and more signals

- Move incidents into SQLite: incidents, alerts, evidence, timeline, mitigations, approvals, postmortems, scans, GameDay runs and audit log. Import existing `.sre-kit/incidents/*.json` files without deleting them. Each triage run saves a new immutable EvidenceBundle.
- Add one YAML config file with a `config.example.yaml`. It holds the URLs, services, label mapping, PromQL per service, Argo CD apps, runbooks, scan folders and execution settings. Existing environment variables keep working. Secrets come only from environment variables and are never stored, logged or returned.
- Every integration is optional. The tool must be useful with only Prometheus configured.
- Add `sre-kit doctor`: check the config, test each connection read-only, run each query once, and explain problems in plain words.
- Add the signals below, each with fixtures and tests. Poll them on an interval as well as receiving webhooks. A signal I haven't configured shows "Not configured", not healthy.

| Group | Signals |
|---|---|
| Errors | Existing burn rates, plus general 5xx |
| Latency | Burn rate on a latency SLI (slow requests / total requests, above a threshold per service), plus p95 and p99. This must catch slow 200 responses. |
| Traffic | Drop to zero or far below normal, and `absent()` series. Error ratios go NaN or silent at zero traffic, so this check must not depend on them. |
| Saturation | CPU and memory against traffic, connection pools, disk space, disk I/O, OOMKills, crash loops and pods NotReady |
| Canary | Error ratio, plus p95 and p99 latency ratio against stable |
| Telemetry | Failed or missing scrape targets, stale data, and OTel Collector refused, dropped or failed exports for metrics, logs and traces |
| Logs and traces | Read-only adapters for Loki and Tempo behind an interface that allows other backends. Triage shows error-log counts by pattern against baseline, and links to slow or failed traces. Don't build log or trace storage. Redact likely secrets before saving or sending anything to the LLM. |
| Probes | Blackbox probe failures, probe latency and TLS expiry, by default a ticket at 14 days and a page at 3 days |
| Control plane | Argo CD OutOfSync, Degraded and failed syncs, by polling and by a token-protected webhook. Brief OutOfSync during a normal sync must not alert. |

- Changes made after symptoms began cannot be the cause. Show them separately.

## Phase 3: The console, then Detection

Build the console, its menu and the overview, with Detection as the first working tool. Each later phase adds its tool to the menu.

Serve plain HTML, CSS and JavaScript from `src/sre_kit/web/`, with a shared folder and one folder per tool. Use no CDN, build step or external fonts, and include the files in the installed package.

For all seven tools:
- `--demo` works with nothing else running.
- Every item has its own URL, so a refresh keeps my place.
- Dark theme, readable at 3am: high contrast, large status text, never color alone, full keyboard use, usable at phone width.
- Design the empty, loading, error and stale states. The LLM must never delay the evidence.
- The security rules in Phase 6 apply to every dashboard.

**Detection tiles:** the nine groups from the Phase 2 table. Each shows the worst service, current value against threshold, a small trend and data age. Expanding one shows every check, the query used, and a "How to connect" link when it isn't connected. Below the board: open and recent incidents. I can acknowledge, change severity, create an incident by hand, resolve it, and trigger a demo incident in demo mode.

## Phase 4: The data behind the signals

A check is useless without data, so build a detection pack in `deploy/detection-pack/`. My omni-obs platform (github.com/Kanim21/omni-obs-platform) is the first target. Its Prometheus currently scrapes only the OTel Collector (ports 8889 and 8888) and itself. Its collector sends traces only to `debug`, it has no logs pipeline, and it generates only synthetic metrics.

- Kustomize components I can turn on one at a time: Thanos Query scrape, kube-state-metrics, node-exporter, cAdvisor scrape, Argo CD metrics scrape, blackbox exporter, Alertmanager, Loki with a log collector, and Tempo.
- **Fix a dead alert:** my `query-success-rate` and `query-latency-p99` rules read `job="thanos-query"`, but no scrape job has that name, so they can never fire. Add the scrape job and prove it.
- A small sample service with stable and canary versions. It exposes request, error, latency-histogram and connection-pool metrics, writes logs and sends traces. Switches make it slow, failing, silent or out of memory.
- Prometheus alert rules for every group in the Phase 2 table, each with `service`, `severity` and `runbook_url`, plus `promtool` unit tests.
- Pin image versions, and set resource requests, limits and probes, so the pack passes `sre-kit check`. Size it for kind on a laptop and state the memory each component needs.
- Don't edit the omni-obs repo. Write the exact changes it needs as a patch file with instructions, since Argo CD there has auto-sync and self-heal on and would undo manual changes.
- `sre-kit lab up`, `lab break <signal>` and `lab down` run only against a kind cluster named `sre-kit-lab`. They refuse any other context. I run these, not you.
- `sre-kit lab prove` breaks each signal in turn, checks that the Detection dashboard fires the right tile, restores it, and records the result in the coverage list.

## Phase 5: Triage tool

Today it has four symptom checks, change scoring and a summary. Build these tiles:

| Tile | What it must do |
|---|---|
| Symptom | Name what is failing, using every signal group, each marked fired, quiet or unknown |
| Onset | Estimate when it started from the data. Today it assumes 10 minutes before the alert. |
| Scope | Show which services, clusters, endpoints, versions and pods are affected, and which are not |
| Changes | Ranked changes with the full score breakdown, and later changes shown separately |
| Dependencies | Check configured upstream and downstream services, and say whether the fault starts here or elsewhere |
| Load and capacity | Separate a traffic surge from a fault |
| Logs and traces | New error patterns against baseline, and example failed or slow traces |
| Past incidents | Similar earlier incidents and what fixed them |
| Verdict | Likely change, "No likely change found" or "Not enough data", with evidence for, evidence against, what couldn't be checked, and a read-only command to confirm it |

I can start triage from an alert file, a Detection incident, or just a service and time. I can rule out a suspect, add a finding and rerun. Label the summary LLM or template.

## Phase 6: Mitigation tool

Today it prints a rollback command and asks y/N. Build these tiles:

| Tile | What it must do |
|---|---|
| Options | Compare rollback, Git revert, scale, canary abort, flag off, failover and "wait and watch", with reason, risk and expected effect. Rank safest first. |
| Safety checks | Target exists, history exists, auto-sync and self-heal, database migrations since the target version, enough healthy replicas, another rollout in progress |
| Preview | Exact command, cluster context, current and target version, and a real dry run where the command supports one |
| Approval | Who, when and why |
| Execution | Progress, output and exit code |
| Recovery | Watch the original signal for a set period: Recovered, Not recovered or Unknown. If not recovered, offer the next option. |
| Hand-off | Send the chosen action, result and recovery state to the incident timeline, so the Response tool can share them. This tool never sends messages itself. |
| Audit log | Every preview, approval and execution, including failures |

- Flow: preview, dry run, type the service name, execute, record.
- An approval expires after five minutes, works once, and is void if the target changed since the preview. Prevent double execution, including two browser tabs.
- Argo CD refuses a rollback while automated sync is enabled, and self-heal can undo a direct `kubectl` change. For those apps, recommend a Git revert and explain why. Never disable auto-sync for me. My omni-obs app has both turned on.
- Terraform, feature-flag and failover actions are always copy-only. For a Git revert, the tool can also open a **draft** pull request after I confirm the repository, branch and diff. It never merges, approves or pushes to the default branch.
- Never close an incident automatically.
- Security for every dashboard: check Host and Origin headers, protect every state-changing request against CSRF, escape external text, use a strict Content Security Policy with no inline scripts, and limit request sizes. A dashboard needs its own token, separate from the webhook token, when it isn't on localhost.
- The audit log is append-only.

## Phase 7: Learning tool

Today it writes one Markdown draft with fixed action items. Build these tiles:

| Tile | What it must do |
|---|---|
| Timeline | Merge alerts, changes, notes, actions and recovery. I can add, correct and hide entries. |
| Impact | Measured duration, failed requests and error budget used, plus my own description of customer impact |
| Contributing factors | More than one factor, each linked to evidence. Say "likely contributing change", not "root cause", unless I write it. |
| What went well and what didn't | Suggested from evidence, edited by me |
| Action items | Owner, due date, status and overdue warnings. Suggestions are specific to the incident, not just its failure type. Drafts for GitHub issues are copy-only. |
| Decisions | ADR drafts with correct numbering |
| Document | Edit, save, version history, review state, and export to Markdown. Regenerating creates a new version and never touches my edits. |
| Trends | Time to detect, acknowledge, mitigate and recover; repeat causes; open actions. Say when there are too few incidents to draw a conclusion. |

Mark anything the data doesn't support as "Needs your input". Search all past postmortems. I can also write one by hand, with no incident from the other tools.

## Phase 8: Prevention tool

Today it checks resources, image tags, readiness probes, zero timeouts, runbooks and ADR links. A manifest with a privileged container, host networking and a plain-text password passed with no findings, and so did Terraform open to `0.0.0.0/0`. Build these tiles:

| Tile | What it must do |
|---|---|
| Workload basics | The existing checks, plus liveness and startup probe mistakes, and limits below requests |
| Resilience | Single replica, no PodDisruptionBudget, no spread across nodes, unsafe rollout settings |
| Security | Privileged, host access, running as root, plain-text secrets, broad RBAC |
| Terraform | Open network rules, deletion protection off, no final snapshot, unencrypted storage. Parse HCL properly, not line by line. |
| Alerts and SLOs | Invalid PromQL, queries for jobs that are never scraped, missing runbooks or service labels, runbook links to missing files |
| Risky change | Compare two Git versions and flag timeouts, limits, secrets, ingress and migrations that changed |
| Lessons | Link each postmortem action to the check that now prevents a repeat, and show actions with no check |
| History | Findings over time, new against existing, and suppressions with a reason and expiry date |

- Render Kustomize and Helm when those tools are installed. Otherwise show "Unknown", not a pass.
- Use kube-linter, promtool and a Terraform scanner when they are installed, and combine duplicates. Built-in checks still work without them.
- Every finding has a stable rule ID, file, line, reason and suggested fix. Never edit my files.
- `sre-kit check` can fail CI on new findings only. Scan only folders allowed in the config.

## Phase 9: Verification tool

Today it replays four made-up incidents and saves nothing. Build these tiles:

| Tile | What it must do |
|---|---|
| Logic replay | The four existing scenarios, plus one per signal group |
| Must not blame | Traffic surge with no bad change, unrelated deploy, healthy metrics, and a change made after onset |
| Tool failures | Prometheus down, missing metrics, repeated webhook, LLM offline, hostile alert text |
| Live detection | In the `sre-kit-lab` cluster only: break something, then measure how long until Detection fires |
| Recovery | In the lab only: run the mitigation and prove the service recovered |
| Alert path | Send a labeled test alert through Alertmanager and confirm that it becomes an incident |
| Past incidents | Turn a real incident into a repeatable scenario, and link it to its postmortem |
| Drills | A timed practice run for a person: hide the answer, record the diagnosis, then score it |
| Scorecard | Pass, fail and time per run, compared with earlier runs, with regressions highlighted |

Always say whether a result came from replay or from the live lab. A replay pass proves the tool's logic, not that a real system would survive.

## Phase 10: Response tool

This covers what platforms like incident.io do: on-call, paging, Slack and Teams, and status pages. Build these tiles:

| Tile | What it must do |
|---|---|
| Active incidents | Severity, lead, roles, current state, next update due and time open |
| On-call | People, rotations, time zones, daylight saving, overrides and swaps. Always show who is on call now and next, and flag gaps in cover. |
| Paging | Escalation steps with waits, acknowledge, escalate and re-page. Every attempt shows Sent, Delivered, Failed or Unknown. |
| Slack and Teams | Create or link an incident channel, invite responders, post updates, and record chosen messages on the timeline |
| Roles and tasks | Incident lead, communications and operations roles, with checklists and hand-over notes |
| Updates | Drafts for responders, managers and customers, with a reminder when the next one is due |
| Status page | Components, current incidents, maintenance and history, in internal and public versions |
| Follow-ups | Open actions from the Learning tool, with owners and due dates |
| Delivery health | Last successful test of each channel, last heartbeat, and failed messages with retry |

**Paging**
- Put providers behind one interface: a push service such as ntfy, email, and Twilio for SMS and voice. Allow handing off to PagerDuty instead, for teams that already have it.
- Page only for page-severity incidents by default. Group repeats so one incident never causes a flood, and set a maximum page rate.
- Sending succeeded doesn't mean a person saw it. Keep escalating until someone acknowledges.
- Escalation timers survive a restart. Two running copies must never page twice.
- Send a regular heartbeat to an external monitor I choose, so something outside this tool alerts me when it stops. Show a clear warning if no heartbeat is set up.
- Explain in the README that paging needs an always-on server, because a laptop that sleeps will miss pages. Include a container image and Kubernetes manifests that pass `sre-kit check`, and advise running it outside the cluster it watches.

**Slack and Teams**
- Do Slack first, using Socket Mode so no public address is needed. Support `/incident` to declare, acknowledge, change severity, assign the lead, post an update and resolve.
- Check the user and channel against the config for every command. Request the fewest permissions that work, and list them in the README.
- Anything that changes a live system can't be approved from chat. Chat links to the Mitigation tool, where the full confirmation applies.
- For Teams, start with outgoing notifications. Say in the README what the Teams version can't do.
- Messages from chat are untrusted text. If the chat service is down, the incident continues and unsent messages are queued.

**Status page**
- Generate a static site I can host separately, such as on GitHub Pages, so it stays up when my systems are down. Include an RSS feed.
- Public updates are never automatic. I see the exact text and approve each one. Remove internal hostnames, names, secrets and suspected causes from drafts, and flag anything doubtful.
- Internal updates can be automatic when I turn that on.

**Testing:** use fake providers only. Never send a real page, message or public update while building. `sre-kit response test-page` sends one clearly labeled test, only when I run it. In demo mode, all sending is simulated. Test missed acknowledgments, provider failure, a restart in the middle of an escalation, duplicate alerts, a clock change and an empty rotation.

## Phase 11: Test the tools everywhere

I want to test the kit on every platform below. Build one command for all of them: `sre-kit practice list`, `check <target>`, `up <target>`, `run <target>` and `down <target>`.

| Target | Where it runs | Tools to test |
|---|---|---|
| `lab` | kind on my Mac | All |
| `otel-demo` | kind on my Mac | 1, 2, 4, 6 |
| `chaos-mesh` | kind on my Mac | 1, 2, 3, 6 |
| `itbench` | kind on my Mac or a larger server | 2, 3 |
| `aiopslab` | kind on my Mac or a larger server | 1, 2, 3 |
| `killercoda` | Browser | 1, 2, 3, 5, 6 |
| `iximiuz` | Browser | 1, 2, 3, 5, 6 |
| `kodekloud` | Browser | Whatever `check` finds it can support |
| `sadservers` | Browser | 2, by pasted host check |
| `linux-vm` | A virtual machine on my Mac | 2, by host check |

**For every target**
- `check` runs first and is read-only. It reports the memory, disk, access and software available against what is needed, says plainly which tools will work there, and never starts something that won't fit.
- Read each project's current documentation before writing its setup. Pin versions. Don't guess commands, limits or result formats, and record sources in `DECISIONS.md`.
- `up` and `down` work only on clusters this kit created or that I confirm are disposable. Never touch any other cluster.
- Each run saves the target, version, fault, time to detect, what Triage said, what the true cause was, and whether it recovered. Results appear in tool 6, Verification, grouped by target, with misses shown as clearly as passes.
- **Blind mode:** pick a fault at random, hide which one, and reveal it only after Triage has answered. The kit must not read the answer from the fault system's own settings, names or labels.
- Never tune thresholds or scoring to one target. If a rule changes because of one, rerun all the others and show what got better and worse.
- Build in this order: `lab`, `otel-demo`, `chaos-mesh`, `killercoda`, `iximiuz`, `linux-vm`, `sadservers`, `kodekloud`, `aiopslab`, `itbench`. If one proves impractical, finish the rest and tell me why.

**OpenTelemetry Demo**
- Its documentation asks for 6 GB of free memory for the app alone, so `check` must confirm that Docker has enough. Offer a smaller profile with fewer services if the project supports it.
- Ship a ready config that maps its services and metric names to all signal groups it can support, plus its Jaeger traces and logs through read-only adapters.
- Drive its built-in fault flags one at a time. Run each fault twice: once with the flag change recorded as a change event, and once without. Without it, "No likely change found" with the right symptom and service is a pass.

**Chaos Mesh**
- Cover killed pods, network delay and loss, CPU and memory pressure, disk faults and DNS faults. Every experiment has a time limit and is cleaned up even if the run is interrupted.

**AIOpsLab and ITBench**
- Write a small connector for each that gives the kit's answer in the format the benchmark expects. Keep the benchmark's own scoring unchanged.
- Report scores as they are, with the version, the number of tasks tried, and which tasks were skipped and why.

**iximiuz Labs and KodeKloud**
- Reuse the small Killercoda lab. Ask for the same disposable-cluster confirmation.

**Linux VM**
- `sre-kit host-check` runs on it over SSH, read-only, using my existing SSH setup. Include five safe practice faults with undo steps: full disk, no free inodes, failed service, port conflict, and a runaway process.

**Killercoda**
- Add `sre-kit lab up --profile killercoda`. It installs a small lab on the existing one-node 4 GB Kubernetes environment instead of creating a kind cluster: the sample service, a small Prometheus, kube-state-metrics and Alertmanager. Leave out Loki, Tempo and the LLM, which show "Not connected". Measure the memory used and keep it under 2 GB.
- The lab normally refuses any cluster except `sre-kit-lab`. This profile is the only exception. It requires the typed phrase `disposable cluster`, a cluster with no more than two nodes, and no namespaces beyond the defaults and its own. Otherwise it stops.
- Killercoda shows web ports through its own address, so the Host and Origin checks must accept a hostname I name with `--allow-host`. Never accept all hosts. Those addresses are not password protected, so the access token stays required.
- Setup must finish within five minutes. Sessions are deleted after an hour, so `sre-kit export` saves the incident, postmortem and GameDay results as one file that I can import on my Mac.
- Create `killercoda/` with three original scenarios in Killercoda's own format: a bad deploy, slow responses that still return 200, and a traffic blackhole. Each has an intro, setup script, steps, verification scripts and a finish page, and can be solved entirely on Killercoda.

**SadServers**
- Its machines are mostly single Linux servers with no Prometheus and no change history, and free ones have no internet. The full kit doesn't fit there, so don't try to install it.
- Add `sre-kit host-check --print-script`. It prints one short, read-only shell script with no dependencies that I can paste into a terminal. It collects load, memory, disk space and inodes, top processes, failed services, listening ports, recent errors and OOM kills as compact JSON, with likely secrets removed.
- Triage can import that JSON and show what looks abnormal and which command to run next. It must not claim to know the cause or suggest a complete solution.
- Never store or publish SadServers solutions.

## Final checks

- Test live adapters against local fake HTTP servers, including timeouts, 401s, 500s and malformed replies.
- Prove by test that execution is impossible in demo mode, when disabled, without confirmation, with an expired or reused approval, and after the target changes. Use a fake command runner.
- Test hostile alert text: HTML, shell characters and prompt injection.
- In the console, take one demo incident from tool 1 to tool 6 without leaving `http://localhost:8000`, with Response updated along the way. Break one tool on purpose and prove that the others keep working. Then start each tool alone and complete its main task. Do both in a real browser at desktop and phone width. Look at the screenshots and fix anything unclear.
- Confirm that all nine groups appear on the Detection dashboard and that, in demo mode, each can be made to fire and recover.
- Confirm that a clean install and `sre-kit ui <tool> --demo` and `sre-kit ui --demo` work with nothing else running, and that a dead Prometheus shows "Unknown".
- Update the README: a five-minute start, connecting each system, enabling execution safely, and known limits.

Finish with a short report: what works, what was tested only against fakes, for each of the seven tools, which capabilities are built, connected and proven, what I must configure, and the exact commands to start it.
