# Runbook: canary (canary worse than stable)

Alerts: `SreKitCanaryErrors` (page) when the canary's 5xx ratio is above 1% and at least
3x stable's; `SreKitCanaryLatency` (ticket) when canary p95 is more than twice stable's.

## Confirm
1. Tool 1 Detection, Canary tile: canary and stable side by side.
2. Make sure stable is healthy; if both fail, this is not a canary problem ([errors](errors.md)).
3. Check that the canary has enough traffic for the ratio to mean something.

## Likely causes
- A code or config change in the new version (tool 1 Changes shows what the canary runs).
- The canary got a config or Secret that stable doesn't have, or is missing one.
- The new version needs a dependency or schema change that hasn't shipped yet.

## Mitigate
- Abort the rollout. With Argo Rollouts: `kubectl argo rollouts abort <rollout> -n <ns>`
  (tool 3 shows it as a command to copy, and runs it only after a fresh confirmation when
  execution is enabled). Without Rollouts, revert the canary's image tag in Git.
- Keep the failing version's logs and a trace for the review before the pods go away.
