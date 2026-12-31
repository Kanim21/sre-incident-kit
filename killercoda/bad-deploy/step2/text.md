A deployment keeps its revisions:

```
kubectl -n shop rollout history deploy/orders
```{{exec}}

Compare the newest revision with the one before it:

```
kubectl -n shop rollout history deploy/orders --revision=2
kubectl -n shop rollout history deploy/orders --revision=1
```{{exec}}

Which revision brought the errors? Write its number to `/root/bad-revision`, for example:

```
echo 2 > /root/bad-revision
```
