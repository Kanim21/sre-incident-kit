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
