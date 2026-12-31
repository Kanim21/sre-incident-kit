Compare the Service's selector with the pods' labels:

```
kubectl -n shop get service orders -o jsonpath='{.spec.selector}'; echo
```{{exec}}

Fix the selector so it matches the pods' `app` label again, for example with
`kubectl -n shop edit service orders`, then probe. Every answer should be `HTTP 200`.
