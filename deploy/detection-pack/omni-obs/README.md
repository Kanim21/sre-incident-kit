# omni-obs-platform: changes for the detection pack

Argo CD runs omni-obs with **auto-sync and self-heal on**, so a change made by hand in the
cluster is reverted within minutes. Every change here goes through Git: apply the patches on
a branch, open a pull request, merge, and let Argo CD sync. Keep auto-sync and self-heal on.

The patches are made against omni-obs-platform `6963468` ("feat: add SLO burn-rate alerting
rules to Prometheus"). They touch only `kubernetes/overlays/single` (the path the
`omni-obs` Application syncs), `kubernetes/base/prometheus-rules.yaml`, and new files.

| patch | what it does |
|---|---|
| `0001-fix-scrape-thanos-query-...` | Adds the `thanos-query` scrape job (`thanos-query:9090`) and fixes `QueryLatencyP99High`'s `handler="/api/v1/query"` to `handler="query"`. Without both, the query SLO alerts can never fire. |
| `0002-feat-add-sre-kit-detection-...` | Adds the `/etc/sre-kit/rules.d` and `scrape.d` hooks and the Alertmanager discovery to `prometheus.yml`, vendors the pack's components into `kubernetes/components/sre-kit/`, turns on the alert rules, and adds the 9 runbooks in `governance/runbooks/sre-kit/` that the rules' `runbook_url` point to. |
| `0003-feat-send-traces-to-Tempo-...` | Turns on the tempo component and adds an `otlp/sre-kit` exporter to the collector's traces pipeline, which until now went only to `debug`. Optional: skip it if you do not want Tempo yet. |

## Apply

```sh
cd ~/omni-obs-platform
git switch -c sre-kit-detection
git am ~/sre-incident-kit/deploy/detection-pack/omni-obs/000*.patch   # or 0001 and 0002 only
git push -u origin sre-kit-detection
gh pr create --fill          # review the diff, then merge
```

After the merge, Argo CD syncs `kubernetes/overlays/single`. Check it in the Argo CD UI
or with `argocd app get omni-obs`, then open Prometheus > Status > Targets: a
`thanos-query` target should be up.

If `git am` stops because the repository moved on, run `git am --abort`. Then apply the
change described in the table by hand on the branch. `verify.py` (below) tells you whether
the result is right.

## Prove it before you merge

```sh
cd ~/sre-incident-kit
SRE_KIT_PROMTOOL=/path/to/promtool .venv/bin/python deploy/detection-pack/omni-obs/verify.py --repo ~/omni-obs-platform
```

The script works on a temporary clone and never changes your checkout. It shows:

- before the patches, the rules select `job="thanos-query"`, but no scrape job has that name;
- after the patches, every `job="..."` in the rules has a scrape job;
- the rule and scrape globs load, and `promtool check config` passes on the exact files
  the Prometheus pod mounts;
- with Thanos-shaped series (`handler="query"`, from Thanos v0.34.1), the query SLO
  alerts fire after the patches. `QueryLatencyP99High` can't fire before them, even with
  the job scraped (`proof/*.test.yaml`).

## Turn on more components

Each component is one line under `components:` in
`kubernetes/overlays/single/kustomization.yaml`. Uncomment one, commit, open a pull request
and merge. The memory limits are listed in `kubernetes/components/sre-kit/README.md`.

- `blackbox` probes Services annotated `sre-kit.io/probe: "true"` (path from
  `sre-kit.io/probe-path`). Add the annotation to the Services you want probed.
- `alertmanager` posts to the kit's webhook at
  `http://host.docker.internal:8080/webhook/alertmanager`, which reaches `sre-kit serve` on
  this Mac from a kind cluster. Create the token Secret from your environment, never in Git:
  `kubectl -n omni-obs create secret generic sre-kit-webhook --from-literal=token="$SRE_KIT_WEBHOOK_TOKEN"`.
  Argo CD does not prune a Secret that is not in Git.
- `argocd-metrics` scrapes `argocd-metrics`, `argocd-server-metrics` and
  `argocd-repo-server` in the `argocd` namespace.
- Do **not** add the kit's `thanos-query-scrape` component as well. 0001 already adds that
  job, and Prometheus refuses two jobs with the same name.

## Known findings in omni-obs that the patches leave alone

`sre-kit check` on the built overlay reports these existing issues. They are not part of
the dead-alert fix:

- the five existing SLO alerts have no `runbook_url` annotation (two of them name
  `governance/runbooks/high-error-rate.md` in their description);
- the `telemetrygen` Deployment has no readiness probe.
