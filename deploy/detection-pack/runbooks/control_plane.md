# Runbook: control plane (Argo CD apps degraded, out of sync, failed syncs)

Alerts: `SreKitArgoAppDegraded` (page), `SreKitArgoAppOutOfSync` (ticket, after 30
minutes), `SreKitArgoSyncFailed` (page).

Argo CD here runs with auto-sync and self-heal on. Keep them on: turning them off to make a
manual fix stick hides the drift and the next sync undoes your fix anyway.

## Confirm
1. `argocd app get <app>` or the Argo CD UI: the resources that are Degraded or OutOfSync
   and the last sync's message.
2. Tool 2 Triage lists the sync history and the commits in it.

## Likely causes
- A commit with an invalid manifest (sync fails), or a resource that never becomes healthy
  (bad image tag, failing probe).
- A field that a controller or webhook mutates, so the app never looks in sync (add it to
  `ignoreDifferences` in Git after review).
- Someone changed the live object by hand; self-heal reverts it and the change keeps coming back.

## Mitigate
- Revert the commit in Git (tool 3 can open a draft pull request after you confirm the
  repository, branch and diff; it never merges or pushes to the default branch).
- Fix the source in Git; Argo CD syncs it.
