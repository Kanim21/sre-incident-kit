Send twenty requests and look at the slowest time, not only the codes:

```
probe
```{{exec}}

`orders` calls `inventory` for each request. Time each one on its own, from inside the cluster:

```
kubectl -n shop exec deploy/orders -- python3 -c '
import time, urllib.request as u
for s in ("orders", "inventory"):
    t = time.time(); u.urlopen("http://%s:8080/api/order" % s).read(); print(s, round(time.time() - t, 2), "s")
'
```{{exec}}

`orders` waits for `inventory`, so its time includes inventory's. Which service is slow on its own?
Write its name to `/root/slow-service`:

```
echo <name> > /root/slow-service
```
