# Runbook: probes (blackbox failures, slow probes, TLS expiry)

Alerts: `SreKitProbeFailing` (page) when less than 80% of probes succeed over 5m,
`SreKitProbeSlow` (ticket), `SreKitTLSCertExpiresSoon` (ticket, under 14 days),
`SreKitTLSCertExpiresVerySoon` (page, under 3 days).

## Confirm
1. Blackbox exporter debug output for the target:
   `http://blackbox-exporter:9115/probe?target=<url>&module=http_2xx&debug=true`
   (port-forward first; it shows DNS, connect, TLS and HTTP phases).
2. Probe from a second place (another pod, or outside the cluster) before believing a
   single probe.
3. TLS: `probe_ssl_earliest_cert_expiry - time()` gives the seconds left.

## Likely causes
- The service is down or has no Ready endpoints.
- DNS or ingress changes.
- An expired or expiring certificate whose automatic renewal failed (cert-manager events).

## Mitigate
- Down: follow [errors](errors.md) and [saturation](saturation.md).
- TLS: fix the renewal (issuer, DNS challenge, rate limits) and let it renew; a manual
  certificate is a last resort and must be recorded.
