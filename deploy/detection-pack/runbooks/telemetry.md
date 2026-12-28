# Runbook: telemetry (scrapes down, exporters down, collector losing data)

Alerts: `SreKitServiceScrapeDown` (page), `SreKitExporterDown` (ticket),
`SreKitCollectorLosingData` (ticket).

Losing telemetry means every other check for that service turns "Unknown". Treat it as an
outage of your eyes, not as quiet.

## Confirm
1. Prometheus, Status > Targets: the scrape error for the target (timeout, 503, connection refused).
2. Is the service itself up? Check its probe ([probes](probes.md)) and pods.
3. Collector: `rate(otelcol_exporter_send_failed_spans[5m])`,
   `rate(otelcol_processor_refused_spans[5m])`, and the collector's own logs.

## Likely causes
- The metrics endpoint broke or moved in a release (path, port, annotation).
- A NetworkPolicy or RBAC change blocking the scrape.
- The collector's memory_limiter refusing data under load, or its backend (Tempo) down.

## Mitigate
- Restore the endpoint or the scrape configuration through Git.
- For collector pressure, raise its memory in Git or reduce what is sent; do not drop the
  memory_limiter.
