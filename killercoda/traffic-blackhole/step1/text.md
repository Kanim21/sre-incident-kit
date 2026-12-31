Probe the shop:

```
probe
```{{exec}}

The answers are `no answer`. The pods are fine:

```
kubectl -n shop get pods --show-labels
```{{exec}}

So look at the Service in front of them, and the endpoints it found:

```
kubectl -n shop get service,endpointslices -o wide
```{{exec}}

Which Service has no endpoints? Write its name to `/root/empty-service`.
