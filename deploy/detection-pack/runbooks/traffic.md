# Runbook: traffic (drop or missing request series)

Alerts: `SreKitTrafficDrop` (ticket) when the 5m request rate falls below 20% of the
previous hour; `SreKitRequestSeriesGone` (ticket) when a scraped service reports no
request series at all.

## Confirm
1. Is the service still scraped? `up{service="<svc>"}`. If it is 0, follow [telemetry](telemetry.md).
2. Did callers stop calling (upstream) or did the service stop answering (this service)?
   Check the callers' error and traffic tiles, and the probe tile ([probes](probes.md)).
3. A drop at a known quiet hour is expected; the rule compares with the previous hour only.

## Likely causes
- An ingress, DNS or load-balancer change sending traffic elsewhere.
- Pods not Ready, so endpoints are empty (`kube_endpoint_address_available`).
- The load source stopped (a batch job, a client release).
- The metric was renamed or relabeled in a release (series gone, traffic fine).

## Mitigate
- Restore routing through Git (Argo CD syncs).
- For a renamed metric, fix the instrumentation or the scrape relabeling; meanwhile the
  Detection tile shows "Unknown" for this service, which is correct.
