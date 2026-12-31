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

## Phase 3: dashboards (shared base and Detection)

29. **One console, and each tool can run alone.** `sre-kit ui` serves the Incident Console
    on port 8000. Each built tool's own FastAPI app (the same app `sre-kit ui <tool>` runs
    alone on 8001-8007) is mounted inside it at `/<tool>`. Each tool keeps its own page,
    script and API. Pages and scripts get their base path from a `sre-root` meta tag, so the
    same files work in both places. `sre-kit ui all` (separate processes) was dropped,
    because the prompt replaced it with the console.
30. **Unbuilt tools are shown but are not links.** The menu, the overview cards and the
    progress strip list all six numbered steps and Response, in order. A tool that is not
    built yet says "Not built yet" and can't be clicked. Running alone, the menu links
    other tools to their own ports, and the page says so.
31. **One session, one CSRF scheme, one token.** The console has one guard: a session
    cookie (`srekit_console_sid`, HttpOnly, SameSite=Strict), CSRF as an HMAC of the session
    ID under a secret generated at startup, and the dashboard token. Mounted tools have no
    middleware or login of their own. A tool running alone has its own cookie
    (`srekit_<tool>_sid`), because browsers don't separate cookies by port. Every POST must
    send the token and a matching Origin. A bearer token (the dashboard token) skips this
    for scripts.
32. **Login only with a dashboard token.** Localhost needs no login. With
    `$SRE_KIT_DASHBOARD_TOKEN` set, every page and API call needs a session, and
    `sre-kit ui` refuses a non-localhost `--host` without the token. The dashboard token
    must differ from the webhook token. Login is throttled after 5 failures a minute, and
    login attempts are audited without the token.
33. **The board never waits on a source.** A background thread evaluates the signals
    (every 5 s in demo, `poll.interval_seconds` live). The page reads the last result, or
    stored readings before the first one, and is marked stale after three missed intervals.
    Triage of a newly opened incident runs in a separate thread, so the LLM never delays
    the evidence.
34. **Detection opens incidents only when `poll.open_incidents` is on.** This is the
    Phase 2 default, and the status line says so. Opening an incident by hand, and the
    demo trigger, are always available. Incidents are never closed automatically.
    Resolving takes two steps and warns while the alert is still firing.
35. **Healthy tiles say "Closest to its threshold"**, not "Worst", so a green tile never
    reads like a problem. Firing, warning and unknown tiles say "Worst".
36. **Coverage keeps three separate facts.** Built means the check exists. Connected means
    a real source answered; demo data never counts. Proven means a `coverage_proofs` row
    exists, written by `sre-kit lab prove` (Phase 4), with its environment and date.
37. **Phone width.** Under 640 px, tables become stacked cards with each cell labeled.
    I checked this in headless Chrome with device emulation at 390 px: no sideways
    scrolling.
38. **Login form parsing.** The login form is parsed with `urllib.parse`, instead of adding
    the `python-multipart` dependency.
39. **The change store is opened with `check_same_thread=False`**, and Runtime creates it
    under a lock, because dashboard triage runs in worker threads (sqlite3 here is
    serialized, threadsafety 3).
40. **Background work runs once.** Inside the console, each tool's background work
    (Detection's signal check) starts once, in the console's own startup. No second copy
    runs for the standalone app, because that app isn't built in the console.
41. **A failing tool stays contained.** If a tool's overview or progress fails, its card
    and menu entry show "Error" with a "!" and the rest answers normally. If a tool fails to
    start, its pages and API answer 503 with a plain error page, while the menu, the overview
    and the other tools keep working. The error names only the exception type, never
    external text.
42. **Attention counts and progress.** A tool's menu count is the number of things it
    says need a person now. For Detection that means groups firing, warning or unknown,
    plus open incidents nobody has acknowledged. Detection's step for an incident is
    "Done" once it is acknowledged or resolved, and "Needs attention" before that. "Next"
    goes to the step after the current page. On the overview it goes to the first step
    that isn't done.
43. **The board fits at 1440x900 with the menu open**, even with an incident selected.
    The progress strip is one line per step and the status line doesn't wrap at desktop
    width. Measured in Chrome: the board's bottom edge is at 876 px with a selection and
    749 px without. Under 800 px the menu folds into a bar with a Menu button.


## Phase 4: detection pack

44. **One file per component in a shared directory.** Prometheus allows a wildcard only in
    the last path element of `rule_files` and `scrape_config_files`, so `*/*.yaml` is
    rejected. Each component mounts its single scrape or rule file with `subPath` into
    `/etc/sre-kit/scrape.d/` or `rules.d/`, and Prometheus globs `*.yaml` there. The
    scrape and rule ConfigMaps keep Kustomize's hashed names, so turning a component on
    or off restarts Prometheus with the new set. The Loki, Tempo and collector configs keep
    fixed names: their own pods read them.
45. **Every component patch names its target** (`target: {kind: Deployment, name:
    prometheus}`). A patch with no namespace does not match an object that sets one,
    which omni-obs's Prometheus does.
46. **The cAdvisor ClusterRoleBinding subject.** Kustomize rewrites a subject's namespace
    only when the ServiceAccount has none of its own. omni-obs declares its accounts with
    `namespace: omni-obs`, so the vendored copy in the omni-obs patch says `omni-obs`, and
    the kit's copy keeps `default` for overlays that set a namespace (the lab does).
47. **`sre-kit check` skips Kustomize patch files** listed under `patches`,
    `patchesJson6902` or `patchesStrategicMerge` in a kustomization. A patch carries only
    the fields it changes, so checking it as a full workload reported 50 false criticals
    (no image, no limits, no probes). The full resources beside it are still checked.
    This extends the checker; no existing test changed.
48. **The kind node image is kind's default** for the installed kind version (v0.31.0
    here). Pinning a node image that doesn't match the kind binary breaks `kind create`,
    and the lab's workloads, which are pinned, are what `sre-kit check` covers.
49. **`runbook_url` points to `governance/runbooks/sre-kit/<group>.md` in
    omni-obs-platform on GitHub.** That is where patch 0002 puts the runbooks, so the
    links work once it merges. The same files are in `deploy/detection-pack/runbooks/`.
50. **Control plane is not proven in the lab.** The lab has no Argo CD. `lab break
    control_plane` refuses with the reason, and `lab prove` reports it as skipped, so its
    coverage never shows as proven. Argo CD in kind would add several hundred MiB on top
    of the lab's 3 GiB, past the laptop budget.
51. **The SLO assumptions.** The error-budget alerts assume a 99.9% availability SLO and
    the latency alerts a 99% target (tool 1's defaults), with the standard 14.4x/6x
    multi-window burn rates.
52. **The lab uses its own kubeconfig.** `<state-dir>/lab/kubeconfig` is written by
    `kind create`/`kind export kubeconfig --name sre-kit-lab`. Every `kubectl` call passes
    `--kubeconfig` and `--context kind-sre-kit-lab`. The guard checks that:
    - the file holds only that context;
    - its server is on loopback;
    - the cluster's only node is `sre-kit-lab-control-plane`.

    So `KUBECONFIG` and the user's current context can never redirect a lab command. The
    webhook token goes to `kubectl apply -f -` on stdin as a Secret manifest, never in
    argv.
53. **`lab restore` is the overlay itself.** Every break is a `kubectl set env` or
    `scale` on the sample Deployments. Re-applying `overlays/lab` puts them back (apply
    compares against the last applied state), and each break starts by applying it, so
    breaks never stack. `lab prove` uses the same evaluation as the Detection dashboard
    (`SignalEngine.evaluate` + `summarize`). It records a proof only when all of these hold:
    - the tile was not firing and not Unknown before the break;
    - it fired;
    - it recovered after the restore.
54. **omni-obs gets a vendored copy and a patch series, not a remote base.** The
    components are copied into `kubernetes/components/sre-kit/` by patch 0002, so the
    omni-obs repository builds on its own and Argo CD syncs from it alone. The
    `thanos-query` job goes straight into omni-obs's `prometheus.yml` (patch 0001), so the
    kit's `thanos-query-scrape` component isn't vendored (two jobs with one name are
    refused). Patch 0001 also fixes `handler="/api/v1/query"` to `handler="query"`, the
    label Thanos v0.34.1 really uses. Without that fix, `QueryLatencyP99High` stays dead
    even with the job scraped. `omni-obs/verify.py` proves both on a temporary clone.
55. **Rules that read `up` exclude the blackbox job.** The blackbox exporter's own `up`
    carries the probed service's label, and its value says nothing about scraping that
    service. The rules are otherwise job-agnostic, so they work in omni-obs, where the
    sample service's `kubernetes-pods` job doesn't exist.
56. **Fluent Bit's config is not validated offline** (there is no macOS binary). Loki,
    Tempo, the collector and Prometheus are each checked with their own binary.

## Phase 5: Triage tool

57. **Detection is evaluated at the alert time for triage.** The Symptom tile and the
    dependency check use the same `SignalEngine` as tool 1, so "fired" means the same thing
    in both. If that evaluation fails, every group is Unknown with the reason, never quiet.
58. **Onset comes from the data; the windows move only when it's earlier.** The onset is
    the start of the run of bad points (error ratio or p99 past their thresholds) that
    ends at the alert, searched back `triage.onset_search_minutes` (60). The incident
    window moves only when that start is earlier than alert−10 min. A later start leaves
    the windows alone: the alert itself proves something was wrong by then. With no data
    the onset is "assumed" and the tile says Unknown.
59. **Scope.** "Errors" in the scope query means 5xx plus 401/403, the same classes the
    error signals use. A value is *affected* when its error ratio is at least 1% and at
    least 3× (`spike_ratio`) its own baseline. A label with no values, or only blank
    values, is Unknown and names the `triage.scope_labels` setting to fix.
60. **Dependencies.** `depends_on` lists the services this one calls (possible causes).
    `called_by` lists its callers (impact only, never a cause).
    - "Elsewhere": a service it calls is failing too.
    - "Here": it is failing and every service it calls is healthy.
    - Unknown: no data for a service it calls, or nothing configured in `depends_on`.
61. **Load.** It's a surge when the request rate reaches 1.5× (`triage.surge_ratio`) its
    baseline, a fault when the error ratio or latency signals fired, and both can hold at
    once.
62. **Past-incident similarity is fixed weights:** same service 0.4, same failure class
    0.3, Jaccard overlap of the fired groups 0.2, same kind of likely change 0.1. An earlier
    incident is listed when its score is at least 0.4. "What fixed it" is the resolve note
    on its timeline, else its mitigation, else "not recorded".
63. **Findings never score.** A finding (supports / contradicts / context) is shown in the
    verdict's lists with its author. It is kept out of `llm_view()`, so free text can't
    steer the model, and it never changes a score or rank. Ruling out a change removes it
    from the ranking (kept, with its old score, in a "ruled out" list) and the rest rerank.
    Rule-outs, restores, findings and added changes go in the append-only
    `triage_inputs` table (SQLite triggers refuse UPDATE and DELETE).
64. **A change added by hand has no rollback command.** Its id is `manual-<hex>`. It is
    scored like any other change, but Mitigation can't roll it back automatically: the
    text came from a person, not a source of record.
65. **The load report field is `capacity`,** because `load` would shadow
    `EvidenceBundle.load()`.
66. **Triage runs in a background thread; the page polls.** One run per incident at a
    time (a second request reports "already in progress"). The page polls every 1.5 s
    while a run is going, else every 15 s, and keeps typed text across refreshes.
67. **Times typed in the page are UTC** (the field is labeled so). An uploaded alert file
    is read in the browser (≤500 kB) and ingested through the same path as the webhook,
    so mapping, dedup and severity rules are identical.
68. **Tile states.** A Verdict of "No likely change found" and a Changes tile with no
    candidates are Needs attention: someone has to look. "Not enough data" is Unknown. One
    tile whose builder fails shows Unknown with the error, and the other tiles still
    render. Evidence saved before Phase 5 renders with Unknown tiles that say "Rerun
    triage".

## Phase 6: Mitigation tool

69. **"Safest first" ranks by usability, then risk, then expected effect.** Usable options
    come first, then blocked ones, then unavailable ones. Within each group, lower risk
    ranks first. The *recommended* option is marked separately: it is the first usable
    option expected to help (likely or possible). So a low-risk flag-off whose effect is
    "unlikely" can rank above a medium-risk rollback, while the rollback or Git revert is
    still the one recommended.
70. **Auto-sync and self-heal are checks, not settings.** An Argo CD rollback of an app
    with automated sync fails its check, and so does a direct `kubectl` change to a
    workload whose app has self-heal on. Both are blocked, and the Git revert is
    recommended with the reason. Auto-sync only (without self-heal) is a warning for
    `kubectl`, because it would revert at the next sync. The kit has no code path that
    changes an app's sync policy.
71. **Approval binds to a preview hash.** The hash covers the argv, the context, the
    current version, the target version and the live revision stamp. The approval is
    stored with that hash, and execution recomputes it from fresh cluster reads. Any
    difference voids the approval. Spending an approval is a single conditional UPDATE
    (unused, not void, unexpired), so it works exactly once. A row in `executions` keyed by
    kind/namespace/name locks the target across tabs and processes. A lock older than the
    command timeout plus 60 s is treated as stale.
72. **Dry run only where the tool has one.** `kubectl rollout undo` and `kubectl scale`
    get `--dry-run=server`, against the fixed context. `argocd app rollback` and
    `kubectl argo rollouts abort` have no dry run, so the preview says so and shows the
    history entry it restores. Approval requires a passing dry run whenever one exists.
73. **Recovery uses the same checks as triage.** The kit re-runs `run_checks` on the
    signals that fired. The verdict uses the second half of the watch period, so the
    change has time to settle. Still firing is Not recovered. No data is Unknown, never
    Recovered. In demo, recovery is simulated and labeled: only a rollback or revert of
    the likely change recovers. A watch still marked "watching" a minute past its end
    (because the tool stopped) shows as Unknown, with a "Watch again" button.
74. **Copy-only actions are recorded by hand.** For Terraform, flags, failover and a
    revert merged outside the kit, you write one line saying what you did. The kit records
    it as a manual run and then watches recovery. "Wait and watch" needs no note.
75. **Hand-off is a timeline entry.** It is written automatically when a watch ends, and
    can also be added with a button. An identical text is not added twice. The Response
    tool reads it; Mitigation imports no messaging code.
76. **Draft PRs are built by the kit, not by `git`.** The revert is computed from the
    commit's patch. It refuses merges, root commits, renames, more than 20 files, and files
    changed since the commit. It is written through the GitHub contents API to a new
    `sre-kit/revert-<sha>` branch. The client refuses any path containing merge, reviews,
    approve or protection, and any write to a branch outside `sre-kit/` or to the default
    branch. Opening needs the typed repository and branch plus the diff id, and works once
    per prepared draft.
77. **Live cluster reads go through the configured context only.** With no
    `execution.kube_context`, every check is Unknown with that reason; the kit never falls
    back to the current context. Demo reads come from `fixtures/demo_cluster.json`.

## Phase 7: Learning tool

78. **A postmortem's key is the incident id, or `manual-<n>` for one written by hand.**
    A manual one has no evidence, so every measured field says "Needs your input" until
    you enter it.
79. **Timeline edits are an append-only overlay.** A correction or hide is a new row in
    `timeline_edits`, and the latest one for an entry wins. Stored timeline entries are
    never changed. Derived entries (changes, onset, runs, watches) are rebuilt from evidence
    each time and keyed by a stable id, so edits stay attached to them.
80. **Measured values beat entered ones.** Duration comes from the measured onset and
    recovery when those exist. Otherwise it comes from your start and end times, labeled
    "entered by you". Customer impact is always your text.
81. **Generated text never says "root cause".** Factors are worded "likely contributing
    change". The CLI postmortem heading `## Root Cause Evidence` became `## Contributing
    Factors`, and its test changed with it. A factor you write yourself may say root
    cause.
82. **At least two factors.** Factors come from evidence: the likely change, detection
    lag over 5 minutes, Unknown signals, a failing dependency, a traffic surge, and a
    failed or unrecovered mitigation. With fewer than two visible factors, the tile shows
    "Needs your input" and asks you for one.
83. **Action suggestions are keyed to this incident.** Each one names its change, signal,
    run or watch, and can be added once. An issue draft is text to copy. The kit has no
    code path that files an issue.
84. **The ADR folder is read-only.** The next number is the highest of the folder and
    the drafts in the database, plus one. Drafts are downloaded, never written to the
    folder.
85. **Saving checks the version you started from.** A save against an older version is
    a 409 that keeps your text in the editor. Regenerating adds a "generated" version and
    never touches the "edited" ones.
86. **Trend definitions use measured times only.** Detect is the measured onset to the
    alert. Acknowledge is the incident opening to its acknowledgement. Mitigate is the
    opening to the first mitigation run that finished. Recover is the onset to the
    measured recovery. Each metric shows its median, worst and count. Repeat
    causes are a service and change kind, or a matched past-incident class, seen in two or
    more incidents. Conclusions need `min_trend_incidents` incidents (default 5).
87. **Search reads the latest version of each postmortem,** case-insensitive and at
    least two characters long, and returns a snippet. Export is a `text/markdown`
    attachment and is not cached.
88. **Demo coverage says "not connected".** Demo data is not a real connection.


## Phase 8: Prevention tool

89. **Terraform is parsed by the kit's own HCL parser** (`sre_kit/hcl.py`). It handles
    blocks, attributes, lists, objects, heredocs, comments and expressions, with line
    numbers. Adding python-hcl2 would bring a new dependency. A file that doesn't parse
    is a critical `hcl-parse-error`, never a pass.
90. **PromQL is checked by the kit's own validator** (`sre_kit/promql.py`). It was checked
    against promtool 2.51 on the test expressions. It is stricter than promtool in one way:
    a rule whose result is a range vector or a string is rejected. promtool only parses
    rules, but Prometheus fails such a rule when it evaluates it. When promtool is
    installed, its findings are merged in as well.
91. **A finding's fingerprint is rule, file, object and a hash of the reason, without the
    line.** Moving code doesn't make a finding "new". The same fingerprint is used by
    `sre-kit check --baseline` and by suppressions.
92. **The first scan of a folder is the baseline.** Nothing is "new" until there is a
    previous scan to compare with. History shows "first scan". A suppressed finding counts
    as neither fixed nor new.
93. **Suppressions need a reason (at least 5 characters) and an end date at most 365 days
    away.** They are append-only. Revoking one adds a row and never deletes or edits the
    suppression. An expired suppression stops hiding its finding.
94. **Annotation exceptions need a reason.** `ignore-check.sre-kit/<rule>: "<reason>"` on
    an object excepts that rule for that object. An empty reason doesn't count. The lab
    and detection-pack manifests carry such annotations for their deliberate host access
    (node-exporter, Fluent Bit) and single replicas.
95. **External tools.** A tool is used when it is on PATH, or when `SRE_KIT_<TOOL>` names
    a binary. `SRE_KIT_SCAN_TOOLS=off` and `scan.external_tools: false` turn them off. The
    tests run with them off unless a test uses fakes. Tools run with no shell, a temporary
    home, `KUBECONFIG=/dev/null`, a timeout and output capped at 20 MB.
96. **Duplicates are merged by file, object, container and an equivalent rule.** A
    kube-linter check with no built-in equivalent stays as `kube-linter:<check>`. A
    Terraform scanner finding stays as `<tool>:<id>` unless its id or title maps to a
    built-in rule. Only the first installed Terraform scanner runs (tfsec, Trivy, then
    Checkov). None is installed on the build machine, so their parsers are tested with
    recorded JSON shapes only.
97. **Rendering.** Only kustomizations that no other kustomization references, and that
    are not Components, are rendered. One that refers to a remote base (directly or
    through another), or that can't be parsed, is never rendered, so nothing is fetched.
    It is shown as Unknown. Rendered findings map back to the object's source file, or to
    the kustomization or Chart.yaml when the object has no single source.
98. **Demo mode uses the built-in checks only,** so the demo gives the same result on
    every machine. Its Risky change repository is built from `fixtures/prevention_history`
    with fixed authors and dates.
99. **Risky change reads Git with hooks, fsmonitor, protocols and global/system config
    turned off.** Refs must look like a branch, tag or commit (no `..` and no leading
    `-`), and the repository must be inside `scan.paths`. Commit messages are never read.
    Secret values are never shown: only that they changed.
100. **Lesson links are suggested from words in the action item but chosen by a person.**
    A link can point at a rule or at a risky-change kind (`change:timeout`). Links are
    append-only, and the latest one wins.
101. **`sre-kit check` keeps its old behavior by default** (exit 1 on critical findings,
    the same formats). `--baseline FILE --new-only` fails on new findings only. With
    `scan.paths` set, a folder outside it is refused.

## Phase 9: Verification tool

102. **Triage now drops changes to services the alerting service doesn't depend on.** The
    new "unrelated deploy" must-not-blame case showed that a deploy to an unrelated service
    in the window could be named. `decide_verdict` now ignores a candidate whose service is
    neither the alerting service nor in its `depends_on`. This changes Stage 2's behavior.
103. **Live detection and Recovery run only from the CLI, by you, against `sre-kit-lab`.**
    `sre-kit lab prove` and `sre-kit lab recover` record their results on the scorecard
    (mode `lab`). The page shows the commands and never runs them. Recovery is offered only
    for signals a rollout can break and undo.
104. **Recovery uses Stage 3's own rollback command** (`kubectl rollout undo ... --to-revision`)
    built from a change event for the bad rollout, so the lab proves the code you'd use in an
    incident. It asks you to type "roll back"; if you decline, the lab is restored and
    nothing is recorded.
105. **The alert path needs the typed phrase "send test alert", every time,** on the page and
    in the CLI, and warns that a real Alertmanager route may page someone. The alert is
    labeled `sre_kit_test=<id>`, says in its annotations that it isn't a real problem, and is
    resolved after the check. The incident it creates is never closed by the kit. In demo
    mode the alert goes straight into the demo database and the result says "Simulated".
    The kind lab has no Alertmanager, so the lab config doesn't set one.
106. **Every result names its source:** "Replay (synthetic data)", "Replay (recorded
    incident)", "Live lab (sre-kit-lab)", "Live system" or "Simulated (demo: nothing sent)".
    Every replay tile repeats that a replay pass proves logic, not survival.
107. **The scorecard compares a case with its previous run of the same mode,** so a replay
    is never compared with a lab run. A regression is pass-then-fail, or 1.5x and at least
    1 s slower (smaller jumps are timing noise).
108. **Drills hide the answer everywhere while open:** the scenario's results, the cases built
    from the same scenario (the tool failures use the auth scenario), and the scenario keys,
    which are replaced with opaque ids. The alert summary is replaced with a neutral
    "<alert> firing on <service>" because the GameDay summary named the scenario. Changes are
    shown in time order as change-1, change-2... because their ids can name the scenario.
    One answer per drill; drills and answers are append-only.
109. **Drill scoring: cause 50, failure class 30, time 20** (full under 10 minutes, half under
    20). When no change caused the scenario, "no change" earns the cause points and "no
    failure class" earns the class points, so the total is still out of 100.
110. **A past incident is saved with the cause a person names,** chosen from the changes the
    kit saw, or "no change". The kit's own pick is preselected but not assumed. Saved
    scenarios are append-only, keyed by incident id, and link to the incident's postmortem
    in Learning.
111. **The first visit runs the three built-in replay suites once** when no result exists, so
    the tiles are never empty. They take about a second, read nothing outside the process
    and send nothing.
112. **`gameday_runs` accepts the mode `live`** as well as `replay` and `lab`, for the alert
    path against a real Alertmanager.

## Phase 10: Response

113. **One escalation per incident.** Repeated alerts attach to the open incident (Stage 1
     grouping), and the escalation table is keyed by incident id (`INSERT OR IGNORE`), so a
     flood of duplicate alerts produces one escalation.
114. **Claim before send.** Each page is inserted as an attempt keyed
     `incident:round:step:person:channel` before the provider is called. A second copy, or a
     repeat pass, finds the claim and does not send. A claim left in "sending" for 2 minutes
     (the process died mid-send) becomes **Unknown** and is never re-sent automatically: a
     duplicate page is less bad than a silent one, but an unknown one stays visible for a
     person to retry.
115. **A lease picks one paging copy.** Copies sharing a database take a 60 s lease; only the
     holder pages, flushes the outbox, sends reminders and pings the heartbeat. Copies with
     separate databases can't coordinate, so the manifests run one replica with `Recreate`.
116. **Escalate until acknowledged.** After the last step the policy starts again from step 1
     (round 2, 3...). Sent never stops paging; only an acknowledgment (dashboard, Slack, CLI)
     or resolve does. There are no acknowledgment links in pages: a link that acknowledges
     anything would be a capability URL anyone with the message could use.
117. **When every page in a step fails, the next step starts at once.** A read timeout is
     Unknown (it may have gone out), so that step waits normally.
118. **The rate limit holds, never drops.** Past `max_pages_per_hour` the step waits a minute
     and the escalation note says why. The hold is audited once.
119. **Clock changes.** Rotations hand over by local wall-clock time, through daylight saving.
     If the system clock moves back more than a minute, the current wait restarts. A jump
     forward fires one step per pass.
120. **Only page-severity incidents page by default.** Lowering the severity stops paging,
     unless a person chose "Page anyway".
121. **PagerDuty hand-off** sends one trigger per incident (claimed like a page) and forwards
     acknowledge and resolve once each. The kit's own escalation doesn't run.
122. **Chat messages go through an outbox:** retried with backoff, marked failed after 8 tries,
     with a Retry button. Paging never waits for chat.
123. **Public updates need two steps:** the server checks the text and returns it with its
     sha256; approval must send the same text and hash, a real name (not the default
     "response dashboard"), and acceptance of any flags. Text the cleaner would still change is
     refused. The title is checked the same way.
124. **Responder updates always go on the internal page.** Automatic ones (on acknowledgment,
     and when an update is due) are posted only when `internal_auto` is on; otherwise a due
     update sends a single reminder to the incident channel.
125. **The public page says "No known issues"** with the build time when nothing is approved,
     never "operational": the page only knows what a person approved.
126. **Slack scopes are the fewest that work:** `commands`, `chat:write`, `channels:manage`,
     `channels:read`, plus `connections:write` on the app token. Private channels and reading
     history aren't requested, so recording a message uses a message shortcut that sends that
     message's text.
127. **Teams is outgoing only** (a Workflows webhook). Commands would need a public bot
     endpoint, which this kit avoids.
128. **The test page is CLI only**, asks for confirmation, is labeled `[TEST]`, has no incident,
     and is audited. The dashboard shows the command.
129. **`SRE_KIT_RESPONSE_WORKER=off`** runs a copy that never pages (the tests set it for
     every test). Slack Socket Mode starts only in live mode with both tokens set.
130. **Planned gaps.** A rotation with set hours is empty outside them by design, so those gaps
     are shown as "Planned" and don't raise the On-call tile. Gaps with no one on the first
     escalation step still do.
131. **Static status pages carry their own CSP** (`default-src 'none'; style-src 'self'`) in a
     meta tag, because the host serving them may not send one.


## Phase 11: practice targets

Sources were read on 2026-12-29/30. Facts the documentation did not settle are listed at the
end of this section and handled so either answer works, or left out.

132. **One command, ten targets.** `sre-kit practice list|check|up|run|down <target>`. The
     targets and their order are in `practice/targets.py` (`BUILD_ORDER`, checked by a test).
     `check` is read-only. It runs only `docker info`/`stats`, `kind get clusters`,
     `helm version`, `kubectl --context <named> get nodes|namespaces` and local
     `kustomize build`. `up` and `run` call it first and start nothing when it says no fit.
     kubectl is never run without `--context`, and never against the current context. A test
     fails if any check call mutates or leaves `--context` out.
133. **Which clusters can change.** Only the kit's kind clusters (`sre-kit-lab`, and
     `sre-kit-aiopslab` with its own kubeconfig file), or a cluster named with `--context`
     that passes the disposable rules. The disposable rules are: the typed phrase
     `disposable cluster`, at most two nodes, and only the default namespaces plus the kit's
     own. All of this is checked before the first change.
134. **Killercoda profile** (`sre-kit lab up --profile killercoda`, overlay
     `overlays/killercoda`). It contains the sample service, Prometheus, kube-state-metrics
     and Alertmanager with memory limits. There is no Loki, Tempo or LLM, so those show
     "Not connected". The limits add up to under 2 GiB (a test renders the overlay with
     `kustomize build` and sums them). After `up`, the memory actually used is read from the
     kubelet summary API and reported. If it is over 2 GiB the run says so; it doesn't hide
     it. Setup has a five-minute budget, and the elapsed time is printed.
135. **`--allow-host`** takes exact host names only. `*`, wildcards, `0.0.0.0`, `::`, lists
     and names with odd characters are refused, and a URL is reduced to its host. The Origin
     check allows the same names. Using `--allow-host` requires a dashboard token, because
     Killercoda's port addresses are not password-protected. The older config field
     `server.allowed_hosts` is unchanged.
136. **`sre-kit export` / `import`** move incidents, alerts, postmortems, GameDay runs,
     coverage proofs and practice runs as one JSON file. Import never overwrites: an existing
     incident is skipped, and result rows identical to existing ones are skipped. Re-importing
     the same file (same sha256) is refused. Columns are whitelisted from the live schema.
     One bad row rolls the whole import back. Import refuses the demo database.
137. **Killercoda scenarios** (`killercoda/`) are generated by one script,
     `killercoda/build.py`, so the three scenarios share a small Python app instead of each
     carrying its own copy. A test checks that the committed files match `build()`. The image
     is `python:3.12-alpine`, pinned by tag. The scenarios are original: a bad deploy, slow
     200s, and a traffic blackhole. Each is solvable inside Killercoda with kubectl alone.
138. **OpenTelemetry Demo** is pinned to app 3.2.0 and Helm chart `opentelemetry-demo`
     0.43.1. It is installed into `sre-kit-lab`, namespace `otel-demo`.
     - **Memory:** `check` asks for 6 GiB of Docker memory (the demo's Kubernetes page). The
       small profile (`--small`, `values-small.yaml`) asks for 4 GiB (the Helm page's figure)
       and turns off OpenSearch, Grafana, accounting and fraud-detection through
       `components.<name>.enabled`.
     - **Config:** `otel-demo/sre-kit-otel-demo.yaml` maps the demo's services to the
       spanmetrics series. Jaeger traces and OpenSearch logs are read through read-only
       adapters (`adapters/otel.py`) over 127.0.0.1 port-forwards that the kit starts and
       stops. The config never names flagd or a flag, and a test checks this.
     - **Signal groups covered:** errors, latency, traffic and saturation (kube-state-metrics
       and cAdvisor), plus telemetry and probes from the lab. Latency burn rate is off,
       because the spanmetrics bucket boundaries are not documented. Latency uses the p95
       threshold check instead. `triage_queries` maps only `rps`, and isn't tuned to the demo.
     - **Flags:** the kit drives 11 flags, one at a time: it patches `flagd-config`, restarts
       flagd, and restores the saved file afterwards. Each flag is run twice: once with the
       flag change recorded as a change event (the description says only "config change",
       never the flag), and once without. Without the record, "No likely change found" with
       the right service and symptom is a pass.
     - **Flags left out:** `loadGeneratorFloodHomepage` (it raises traffic, and the traffic
       check looks for drops); `productCatalogFailure` (its published targeting never selects
       "on"); `kafkaConsumerDead` and `kafkaQueueProblems` (fraud-detection has no server
       spans and is off in the small profile); and `imageSlowLoad` (browser-side only).
139. **Chaos Mesh** is pinned to 2.8.10 and installed by Helm into `chaos-mesh`. It acts
     only on the sample service in `sre-kit-lab`.
     - **Experiments:** pod-failure (stands in for "killed pods": pod-kill is restarted
       within seconds, before detection can see it), network delay and loss, CPU and memory
       stress, and DNS errors.
     - **Limits and cleanup:** every object has `duration: 5m`, a random name with no fault
       type in it, and the kit's managed-by labels. Cleanup deletes by label, in `finally`
       and on SIGTERM, and once more before every run.
     - **Disk faults:** IOChaos needs a mounted volume, and the sample service has none. So
       the disk fault is skipped there, with the reason recorded, and covered on `linux-vm`
       (full disk, no inodes) instead.
140. **The practice engine** runs every target with the same fixed rules (`engine.score`):
     - detection must fire the fault's group;
     - Triage, starting from the first service that fired, must name the right service and
       symptom, and must name the recorded change or say "No likely change found" when none
       was recorded;
     - the signal must recover.

     Nothing is tuned per target. Verification shows each fault's change against its
     previous run on the same target, as better or worse.
141. **Blind mode** picks at random from the faults the target can show, and hides which one
     it picked. The reveal is printed only after Triage's answer has been printed and saved.
     Faults are named only in the kit's own state. The detection pack never mentions chaos,
     flagd or flag names; a test checks the PromQL expressions. A run is refused if the
     signal is already firing before injection.
142. **Results** are stored append-only in `practice_runs`. Each row holds the target,
     version, fault, blind or not, with or without a change, time to detect, what Triage
     said, the true cause, recovered, passed, and the reasons. Verification has a tenth tile,
     "Practice targets": it groups the rows by target, shows misses in red next to passes,
     and lists impractical targets with their reason.
143. **`linux-vm`** uses `sre-kit host-check --ssh HOST`, with `ssh -o BatchMode=yes` and the
     script on stdin, over the user's existing SSH setup. Hosts that look like ssh options
     are refused. There are five practice faults, and each has an undo step that runs even
     when the check fails:
     - full disk and no free inodes, on a small loop filesystem the kit creates;
     - a failed service and a port conflict, as transient systemd units;
     - a runaway process.

     They need passwordless sudo (`sudo -n`). Without it they stop and nothing is changed.
144. **The host-check script** (`--print-script`) is POSIX sh. It is read-only (a test
     rejects rm, kill, curl, wget, python, redirects to `/`, restarts and package managers)
     and has no dependencies beyond coreutils and procps. It prints one JSON object.
     - **Redaction:** secrets are removed in the script and again on import.
     - **Import** (`host-check --import`, or Triage's paste box `POST /api/hostcheck`) is
       stateless: only an audit entry is saved. It lists what looks abnormal and a read-only
       next command for each finding. It never names a cause or a fix. Missing sections show
       as Unknown.
145. **SadServers:** nothing is installed. `practice run sadservers --import FILE --scenario
     NAME --found|--missed` saves your own verdict. The true cause is stored as "withheld",
     and no solution is ever written.
146. **iximiuz** is refused as shipped: its Kubernetes playgrounds have three nodes, over the
     two-node limit. A one- or two-node playground passes the same rules. **KodeKloud**
     gets the small lab if its single-node playground passes the disposable rules, and the
     host check otherwise.
147. **AIOpsLab** is pinned to commit 576c3f0, because the project has no releases.
     - **Cluster:** its own kind cluster `sre-kit-aiopslab`, created from AIOpsLab's kind
       config, with a separate kubeconfig file.
     - **Connector:** `connectors/aiopslab_agent.py` runs `sre-kit practice answer` and gives
       AIOpsLab a `submit(...)` in the format its clients README shows. Its scoring is unchanged.
     - **Tasks:** only detection and localization. Analysis needs values the docs don't
       list, and mitigation would need the kit to change the cluster. Skipped tasks are
       saved with the reason.
     - **No data, no answer:** `practice answer` refuses to answer when no check has data,
       because "nothing fires" would be a false "no".
     - **Scores:** none have been run here.
148. **ITBench is impractical:**
     - its agent output format (`agent_output.json`) is undocumented and lives in the
       evaluator prompts;
     - its scoring is an LLM judge that needs a judge-model credential;
     - its minimum is 16 GB of memory and 8 CPUs, twice this Mac.

     A connector would have to guess the format, so none is shipped. `check` and `run` say
     why.

**Sources**
- OTel Demo: opentelemetry.io/docs/demo/kubernetes-deployment/, /docs/demo/feature-flags/,
  github.com/open-telemetry/opentelemetry-helm-charts (chart opentelemetry-demo).
- Chaos Mesh: chaos-mesh.org/docs/production-installation-using-helm/ and the
  simulate-{pod,network,heavy-stress,io,dns}-chaos pages.
- Killercoda: killercoda.com/creators, github.com/killercoda/scenario-examples.
- iximiuz: labs.iximiuz.com/playgrounds.
- KodeKloud: kodekloud.com/playgrounds.
- SadServers: sadservers.com, docs.sadservers.com.
- AIOpsLab: github.com/microsoft/AIOpsLab (README, clients/README.md).
- ITBench: github.com/itbench-hub/ITBench, ITBench-SRE-Agent.

**Not confirmed from the documentation**
- **Killercoda:** whether the free `kubernetes-kubeadm-1node` image has 4 GB; the exit-code
  meaning of verify scripts (0 is assumed to mean pass, as in the examples); the user and
  directory background scripts run as; and the `{{exec}}` click-to-run syntax.
- **OTel Demo:**
  - the 6 GB (docs) and ~4 GB (Helm page) figures disagree; `check` uses 6 GB, or 4 GB
    with `--small`;
  - the spanmetrics dimension names and histogram buckets;
  - the Jaeger v3 API path behind the frontend proxy (inferred);
  - the OpenSearch service field (`resource.service.name` assumed), and whether Jaeger
    returns hex or base64 trace ids, a numeric or named error code, and 404 or empty for
    no traces. The adapters accept both forms of each.
- **Chaos Mesh:** the DNSChaos install needs `dnsServer.create=true`; this is recalled and
  set explicitly.
- **AIOpsLab:** the orchestrator calls and problem-id naming are as recalled from the
  README examples at the pinned commit.
- **None of the targets has been run end to end from here.** Every test uses fake runners.

## Docker packaging

149. **One image for the whole kit**, from the `Dockerfile` at the repository root. It replaces
     `deploy/response/Dockerfile`, which built the same console; the Response manifests now
     point at the root image. The entrypoint is `sre-kit`, so the manifest's `args` start at
     `ui`.
150. **The token rule is unchanged inside a container.** The console listens on `0.0.0.0`
     there, so it needs `SRE_KIT_DASHBOARD_TOKEN`, even for the demo. A container-only bypass
     was the alternative and was rejected: the published port is outside the kit's control.
     Compose publishes on `127.0.0.1` and stops with a message if the token isn't set.
151. **Compose has two profiles,** `demo` and `live`, rather than one service with a mode
     switch: a missing flag can't turn the demo into live mode. Only `live` mounts `./config`
     (read-only) and adds `host.docker.internal`.
152. **Secrets are passed through by name** (`VAR:` with no value), so an unset one stays unset
     and nothing secret is written into the compose file or the image.
153. **The working directory is `/config`**, so the existing lookup (`./sre-kit.yaml`) finds a
     mounted config, and no config at all is still valid. `SRE_KIT_CONFIG` is no longer set in
     the image, because it made a missing file an error.
154. **Hardened by default:** a non-root user (10001), a read-only root filesystem, `/tmp` as
     tmpfs, all capabilities dropped, `no-new-privileges`, and the base image pinned by
     digest (`python:3.12.16-slim-bookworm`, Docker Hub, 2026-12-19).
155. **Not in the image:** kubectl, helm, kind, docker, ssh and git. `lab` and `practice` stop
     with "not installed", and an approved execution is recorded as failed with the reason.
     Mounting the Docker socket or a kubeconfig is not offered.
156. **Not built here:** Docker wasn't running. The install was run from exactly the files the
     Dockerfile copies, into a fresh environment, and the start command was run from a
     read-only directory with `/data` as the only writable path.

## Killercoda playground namespaces

157. **A real Killercoda Kubernetes playground has two more namespaces**, `cilium-secrets`
     (Cilium, its network plugin) and `ckatbs`, and the small lab refused it. These two names
     are now allowed, but only with `--profile killercoda` and only when
     `/etc/killercoda/host` exists, so the same cluster shape elsewhere is still refused.
     Any other extra namespace is still refused. What `ckatbs` holds couldn't be confirmed
     from Killercoda's documentation; the lab installs into `sre-kit-lab` only and never
     touches it.
158. **`killercoda/start.sh` updates an existing checkout** (`git pull --ff-only`) instead of
     skipping the clone, so running it again picks up fixes.
