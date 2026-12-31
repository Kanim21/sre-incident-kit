Undo the release:

```
kubectl -n shop rollout undo deploy/orders
kubectl -n shop rollout status deploy/orders
```{{exec}}

Then prove it with a fresh probe:

```
probe
```{{exec}}

Every answer should be `HTTP 200`.
