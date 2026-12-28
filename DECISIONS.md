# Decisions

Choices made while carrying out `sre-incident-kit-prompt.md` where the document left room.
Each entry: what was chosen and why (usually: the simpler option).

## Phase 1: live-failure fixes

1. **Execution context is pinned by the tool, not the command.** kubectl gets
   `--context=<execution.kube_context>` appended. A recorded command that already carries
   `--context`, `--kubeconfig`, `--server` or `--namespace=` overrides is refused (display-only).
   Without `execution.kube_context` nothing executes.
2. **Argo CD credentials go through the environment.** `argocd` gets `ARGOCD_SERVER` and
   `ARGOCD_AUTH_TOKEN` from env (read from `argocd.token_env`), never on argv, so they can't
   show up in `ps`, the audit log or the UI.
3. **Postmortem filename = `postmortem-<incident id slug>.md`.** The incident id already
   includes date, HH:MM and service, so two incidents on one service and day never collide.
   Unmapped incidents get a fingerprint suffix.
4. **Regenerating never overwrites.** If the target exists with different content (for
   example your edits), the new draft goes to `-v2`, `-v3`, … Identical content reuses the file.
5. **The LLM explanation goes in its own `explanations` table.** Evidence rows are immutable
   (SQLite triggers refuse UPDATE/DELETE). The explanation is attached when the bundle is read.
   The LLM's culprit is overwritten with the deterministic likely change, and a note is added if it disagreed.
6. **Unmapped alerts are grouped by alertname.** An alert whose labels map to no configured
   service becomes an `Unmapped` incident. Repeats of the same alertname attach to it, not to a new one.
7. **`serve` needs only the webhook token for a non-loopback bind.** The dashboard token
   (separate) applies to the `ui` tools from Phase 3 onward.
8. **Demo forces execution off**, whatever the YAML says. `demo_config()` resets
   `execution.enabled` to false. `run_mitigation` also refuses when `demo=True`.
9. **Likely-change threshold = 0.6** (`triage.min_likely_score`). A candidate also needs a
   matched change type and at least one fired signal. Otherwise the verdict is
   "No likely change found" (or "Not enough data" when every check was unknown).
10. **Onset grace = 0 s by default.** A change whose timestamp is after the first
    over-threshold sample is a "later change": listed separately and never ranked. It is
    configurable (`triage.onset_grace_seconds`) for systems that record change times late.
11. **Severity:** the `severity` label wins. The computed class (14.4x/1h page, 6x/6h page,
    1x/3d ticket, all in `slo.burn_rules`) is stored beside it as `computed_severity`.
    "NNx" is read from the alert text only when the alertname or labels say it is a burn-rate
    alert, and it never lowers a severity label.
12. **GameDay has its own service map** (`gameday_config()`) so its rollback commands pass
    the same validator as live ones. Scenario lists are logic replays on synthetic data and are
    labelled that way in the scorecard.
13. **Embedded rule files in ConfigMaps** are scanned when the data key ends in
    `.yml`, `.yaml` or `.rules`. Findings point at the `alert:` line in the outer file.

## Phase 2: storage, configuration and signals

14. **One check = one or more PromQL parts plus thresholds.** Values come from a range query
    over `signals.trend_minutes` (30) at `signals.step_seconds` (60). The latest point is the
    value, and its age is the data age. Older than `stale_after_seconds` (300) is Unknown (stale).
    A group's state is its worst check: Firing > Warning > Unknown > Healthy > Not configured.
15. **Burn checks come from `alert_mapping.burn_rate_rules`**, so detection and alert
    classification can't disagree. Page rules fire, ticket rules warn. The value is
    min(long, short), so both windows must burn.
16. **Latency SLI = share of requests slower than `latency_threshold_seconds`**, from histogram
    buckets (status code ignored, so slow 200s count). p95/p99 thresholds default to T/2T and 2T/4T.
17. **Traffic never uses error ratios.** The traffic check compares the 5m rate with the
    previous hour (warn < 50%, fire < 20%), and `absent()` catches a service that has vanished.
18. **Zero-fill only when the exporter is present** (`X or 0 * guard`). A missing exporter is
    Unknown with the reason, never a reassuring 0.
19. **CPU/memory near the limit is judged against traffic.** At ≥95% with flat traffic (±10%) it
    fires (likely a regression). With traffic moving it only warns (likely load).
20. **Canary error ratio has a 1% floor.** A canary under 1% errors is never flagged, whatever
    the ratio. The stable ratio is floored at 0.1% to avoid division by zero.
21. **Count thresholds are inclusive** ("fire at 1 crash-looping container"). Other thresholds are strict.
22. **Logs signal:** error lines in the last 5m vs the mean of the previous 12 5-minute buckets,
    with a 10-line floor. If Loki answers with no error lines, the signal is Healthy. If Loki is
    down, it is Unknown. **Traces signal:** failed traces in 15m (warn 5, fire 20, capped at 100).
23. **Argo CD state is debounced and persisted** (store meta `argocd_apps`), so a restart keeps
    the timers. OutOfSync counts only after `argocd_out_of_sync_grace_seconds` (300) with no
    sync running. Degraded/Missing counts after 120s, and a Failed/Error operation counts until
    the next Succeeded. Webhook-only setups don't treat a quiet period as stale (Argo only
    notifies on change), but the reason shows when the last event arrived.
24. **`/webhook/argocd` always needs the webhook token** (503 if none is set). Only apps listed
    in the config are kept, status words must be plain letters, and everything else is
    ignored and counted in the audit log.
25. **The poller only stores readings by default.** With `poll.open_incidents: true`, a
    *Firing* check opens a page incident through the Alertmanager path (fingerprint
    `poll:<check>:<service>`). Healthy sends a resolved alert, which records the alert as
    cleared but never closes the incident. Unknown resolves nothing, and warnings never page.
    The poller runs inside `sre-kit serve` (`--no-poll` to turn it off).
26. **Demo signals are synthetic and deterministic.** `sre-kit signals --demo --fire <group>` /
    `--recover <group>` forces the first eligible service's checks past their thresholds.
    The connection-pool check stays Not configured on purpose, to show that state.
27. **`sre-kit doctor` is read-only.** It parses the config, GETs one health endpoint per
    integration, and runs every signal query once. It never contacts Kubernetes: with
    execution enabled, it only checks that kubectl/argocd exist and that a context is pinned.
    It exits 1 when something must be fixed.
28. **Secrets are redacted** (`redact.py`) from log examples, patterns and the whole LLM
    payload before anything is saved or sent.
