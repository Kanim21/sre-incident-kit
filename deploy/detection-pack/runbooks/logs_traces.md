# Runbook: logs and traces (error log spike, failed traces)

Alerts: `SreKitErrorLogSpike` (ticket) when error log lines run at more than 3x the
previous hour (counted by Fluent Bit); `SreKitFailedTraces` (ticket) when more than 5% of
spans end in an error (span metrics from the trace collector).

## Confirm
1. Loki: `{namespace="<ns>", app="<svc>"} |~ "(?i)(error|exception|fatal|panic)"`.
   Group by message to find the new one.
2. Tempo: search `{ resource.service.name = "<svc>" && status = error }` and open a trace.
3. Compare with the [errors](errors.md) tile: errors that do not show as 5xx are often
   retried or swallowed, which is worth knowing before users notice.

## Likely causes
- A new error path in a release, or a dependency returning errors that are retried.
- A log-level change that turned on noisy error logging (a spike with no user impact).

## Mitigate
- User-facing: treat as [errors](errors.md).
- Noise only: fix the log level in Git; do not silence the alert without a review.
