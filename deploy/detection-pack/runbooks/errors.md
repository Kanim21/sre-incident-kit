# Runbook: errors (5xx ratio and error-budget burn)

Alerts: `SreKitErrorBudgetFastBurn` (page), `SreKitErrorBudgetSlowBurn` (ticket),
`SreKitHighErrorRatio` (page). The rules assume a 99.9% availability SLO (0.1% budget).
A fast burn at 14.4x spends 2% of a 30-day budget in one hour.

## Confirm
1. Open the Incident Console, tool 1 Detection, and select the service. The Errors tile shows
   the 5m ratio and its 30-minute trend.
2. Check whether the errors come from one handler or one pod:
   `sum by (handler, code) (rate(http_requests_total{service="<svc>", code=~"5.."}[5m]))`
   `sum by (pod) (rate(http_requests_total{service="<svc>", code=~"5.."}[5m]))`
3. If only canary pods fail, follow [canary](canary.md) instead.

## Likely causes
- A deploy or config change in the last hour. Tool 2 Triage lists recent Argo CD syncs and commits.
- A dependency is down or timing out. Look for timeouts in the logs (`{app="<svc>"} |~ "(?i)timeout"`).
- Saturation: check the [saturation](saturation.md) alerts for the same service.

## Mitigate
- Bad deploy: revert the commit in Git. Argo CD auto-sync and self-heal stay on and roll it back.
  Do not disable auto-sync and do not `kubectl edit` the live objects; self-heal undoes it.
- Dependency outage: fail over or shed load as your service's own runbook describes.
- Tool 3 Mitigation shows the candidate actions with their evidence; execution needs a fresh confirmation.

## Close
The alert clears when the 5m ratio drops. Keep the incident open until the slow-burn alert
has also cleared, then write the review in tool 4 Learning.
