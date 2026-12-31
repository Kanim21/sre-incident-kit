Look at what changed in the slow service:

```
kubectl -n shop rollout history deploy/inventory
kubectl -n shop get deploy inventory -o jsonpath='{.spec.template.spec.containers[0].env}'; echo
```{{exec}}

A setting was added in the latest revision. Remove it, or roll the deployment back:

```
kubectl -n shop rollout undo deploy/inventory
kubectl -n shop rollout status deploy/inventory
```

Then probe again. The slowest request should be well under half a second.
