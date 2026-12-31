Send twenty requests and count the answers:

```
probe
```{{exec}}

Some answers are `HTTP 500`. Which pods are serving?

```
kubectl -n shop get pods -o wide
```{{exec}}

Look at what the pods say:

```
kubectl -n shop logs deploy/orders --tail=20
```{{exec}}

Write down the version that answers with errors (the body says it), then go on.
