# Upgrade `sre-incident-kit`: safe for real incidents, with one dashboard called Detection

This folder already holds a working CLI and FastAPI kit covering all six stages, with 49 passing tests. **Extend it. Do not rebuild it or rename its modules.** I will use this for real incidents, so live mode is the product. Demo mode is for practice.

## How to work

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
6. **Destructive commands pass validation.** `validate_command` accepts `kubectl delete ns prod`, `argocd app delete checkout` and scaling to zero, and rollback text can arrive from a Grafana annotation. Allow only exact forms: `argocd app rollback <app> <id>`, `kubectl rollout undo deployment/<name> -n <ns> [--to-revision=N]`, and `kubectl scale` within configured limits. Names must match the config. Any other recorded command is display-only.
7. **Alerts without a service label are silently dropped.** My omni-obs alerts carry `slo` and `severity` but no `service`, so they produce no incident. Support a configured mapping from any label, such as `slo`, to a service. Alerts that still don't match become an "Unmapped" incident.
8. **`resolved` alerts are ignored.** Record them on the timeline and mark the alert as cleared. A person still closes the incident.
9. **The webhook can run open to the network.** The README shows `--host 0.0.0.0`, but the token is optional. Refuse to bind beyond localhost unless a token is set.
10. **Critical alerts mentioning "3x" are skipped.** `parse_burn_rate` treats any "NNx" text in an alert name or summary as a burn rate, so the alert is classed as info. Only read a burn rate from text for alerts identified as burn-rate alerts, and never let it lower the alert's own severity label.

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

## Phase 3: The Detection dashboard

Run it with `sre-kit ui [--demo]` at `http://localhost:8000`. Serve plain HTML, CSS and JavaScript from `src/sre_kit/web/`. Use no CDN, build step or external fonts. Make sure the files are included in the installed package.

There is **one dashboard, named "Detection"**. It is the home page, the browser title and the main heading. Everything lives on this page. Don't create separate dashboards.

From top to bottom:

1. **Status line:** overall state, connection status, data age and environment. The overall state can never be better than the worst connected signal, and it says how many signals are unknown or not connected.
2. **Signal board:** all nine groups from the Phase 2 table, visible together without scrolling on a 1440 by 900 screen: Errors, Latency, Traffic, Saturation, Canary, Telemetry, Logs and traces, Probes, Control plane. Each tile shows its state, the worst service, current value against threshold, a small trend and data age. Clicking a tile expands it in place to show every check in that group, the query used and the affected services.
3. **Incidents:** open and recent, with severity, service, age and current step.
4. **Incident panel:** selecting an incident opens it on the same page, with a stepper for **Detect, Triage, Mitigate and Learn**. I can open any step at any time, and the signal board stays reachable.
5. **Prevent and Verify:** sections on the same page. They cover the whole system and link back to incidents, so a postmortem action can link to a guardrail finding, and a GameDay scenario to a past incident.

A tile has exactly one of these states, each with text and an icon: Firing, Warning, Healthy, Unknown (connected but no usable data) or Not connected (with a "How to connect" link to the exact setup step). Every step has the same layout: status, key facts, evidence, next action.

**Coverage list:** a section on the page lists every check with three separate columns: built, connected, and proven. "Proven" means the check fired in a test against that live connection, with the date. Never mark a check as covered just because its code exists.

What each step must let me do:

| Step | On the dashboard |
|---|---|
| Detect | See every signal group on one screen by service, with current value, threshold, state and the query used. See alerts, acknowledge, change severity, create an incident by hand, trigger a demo incident in demo mode |
| Triage | See fired, quiet and unknown checks, ranked changes with the full score breakdown, and the summary labeled LLM or template. Rerun triage. |
| Mitigate | See suggested actions with reason and risk, preview, dry run, confirm, execute, and watch recovery |
| Learn | Generate, edit, save and export the postmortem. Regenerating never overwrites my edits. |
| Prevent | Scan an allowed folder and filter findings by severity, file and fix |
| Verify | Run one or all GameDay scenarios and see expected versus actual, plus past runs |

- An incident timeline is always available, and I can add notes to it.
- Every incident and step has its own URL, so a refresh keeps my place.
- Dark theme, readable at 3am: high contrast, large status text, never color alone, full keyboard use, usable at phone width.
- Design the empty, loading, error and stale states. The LLM must never delay the evidence.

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

## Phase 5: Safe mitigation

- Flow: preview, dry run, type the service name, execute, record. Always show the cluster context and exact command.
- An approval expires after five minutes, works once, and is void if the target changed since the preview. Prevent double execution, including two browser tabs.
- Argo CD refuses a rollback while automated sync is enabled, and self-heal can undo a direct `kubectl` change. Check for both. For those apps, recommend a Git revert as copy-only text and explain why. Never disable auto-sync for me.
- Git, Terraform and feature-flag actions are always copy-only.
- After execution, check the signal and report "Recovered", "Not recovered" or "Unknown".
- Dashboard security: check Host and Origin headers, protect every state-changing request against CSRF, escape external text, use a strict Content Security Policy with no inline scripts, and limit request sizes. The dashboard needs its own token, separate from the webhook token, when it isn't on localhost.
- Keep an append-only audit log of every approval and execution, including failures.

## Phase 6: Learn, Prevent and Verify improvements

- Postmortems mark anything the data doesn't support as "Needs your input". Say "likely contributing change", not "root cause", unless I write it myself.
- Guardrail findings get a stable rule ID and a suggested fix. Suppressions require a reason.
- Add GameDay scenarios for: a traffic surge with no bad change, an unrelated deploy that must not be blamed, a traffic blackhole, missing telemetry, TLS expiry, Prometheus down, and a repeated webhook.
- State on the page that GameDay tests this tool's logic, not the live system's resilience.

## Final checks

- Test live adapters against local fake HTTP servers, including timeouts, 401s, 500s and malformed replies.
- Prove by test that execution is impossible in demo mode, when disabled, without confirmation, with an expired or reused approval, and after the target changes. Use a fake command runner.
- Test hostile alert text: HTML, shell characters and prompt injection.
- Run a browser test that takes a demo incident from Detect to a saved postmortem, at desktop and phone width. Look at the screenshots and fix anything unclear.
- Confirm that all nine groups appear on the Detection dashboard and that, in demo mode, each can be made to fire and recover.
- Confirm that a clean install and `sre-kit ui --demo` work with nothing else running, and that a dead Prometheus shows "Unknown".
- Update the README: a five-minute start, connecting each system, enabling execution safely, and known limits.

Finish with a short report: what works, what was tested only against fakes, which of the nine groups are built, connected and proven, what I must configure, and the exact commands to start it.
