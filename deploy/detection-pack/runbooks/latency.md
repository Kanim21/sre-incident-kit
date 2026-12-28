# Runbook: latency (p99 and latency-budget burn)

Alerts: `SreKitLatencyBudgetFastBurn` (page) when more than 14.4x the 1% budget of requests
take longer than 0.5 s; `SreKitLatencyP99High` (ticket) when p99 stays above 1 s.

## Confirm
1. Tool 1 Detection, Latency tile, for the service.
2. Where is the time going?
   `histogram_quantile(0.99, sum by (le, handler) (rate(http_request_duration_seconds_bucket{service="<svc>"}[5m])))`
3. Compare pods: one slow pod points to a node or a noisy neighbour; all pods point to a dependency.
4. Open a slow trace from tool 2 Triage (Tempo) and find the longest span.

## Likely causes
- A slow dependency (database, external API). Check `db_pool_in_use / db_pool_max`; a full
  pool makes requests queue (see [saturation](saturation.md)).
- CPU throttling: compare CPU usage to the limit.
- A recent change that added work to the request path.

## Mitigate
- Scale out if CPU-bound and the dependency can take more load.
- Revert a recent change through Git (Argo CD syncs it back).
- Raise a timeout only as a deliberate, reviewed change, never to 0 (`sre-kit check` flags that).
