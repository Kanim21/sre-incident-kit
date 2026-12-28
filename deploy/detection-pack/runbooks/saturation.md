# Runbook: saturation (CPU, memory, OOM, crash loops, pools, nodes, disk)

Alerts: `SreKitMemoryNearLimit`, `SreKitCPUNearLimit`, `SreKitOOMKilled` (page),
`SreKitCrashLooping` (page), `SreKitPodNotReady`, `SreKitConnectionPoolSaturated`,
`SreKitNodeNotReady` (page, service `(cluster)`), `SreKitNodeDiskFilling` (service `(cluster)`).

## Confirm
1. Tool 1 Detection, Saturation tile: it shows which check fired and the traffic next to it.
   Rising memory with flat traffic suggests a leak; rising with traffic suggests load.
2. Read-only checks:
   `kubectl -n <ns> get pods -l app.kubernetes.io/name=<svc>`
   `kubectl -n <ns> describe pod <pod>` (Last State: OOMKilled, restart count, events)
3. Pool: `db_pool_in_use{service="<svc>"} / db_pool_max{service="<svc>"}`.

## Likely causes
- A memory leak or an unbounded cache (OOMKilled, memory climbing until the limit).
- A traffic increase beyond what the replicas can take.
- Connection leaks or a slow database holding connections.
- A node under pressure (disk, memory) evicting pods.

## Mitigate
- Load: scale out within the service's limits (tool 3 Mitigation proposes it with a confirmation).
- Leak: roll back the release that introduced it through Git; restarting only buys time.
- Limits: change requests and limits in Git, never on the live object (self-heal reverts it).
- Disk: find what fills it before deleting anything; logs and emptyDirs are common.
