"""Write the three Killercoda scenarios from one source, so the embedded app stays identical.

    python3 killercoda/build.py      # rewrites killercoda/<scenario>/ (committed output)

Each scenario directory is self-contained, in Killercoda's format (index.json with intro,
steps with verify scripts, and finish; backend kubernetes-kubeadm-1node), and can be
solved entirely on Killercoda with kubectl and curl. tests/test_killercoda.py checks the
committed files match this script's output.
"""

from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
IMAGE = "python:3.12-alpine"
NS = "shop"
IMAGEID = "kubernetes-kubeadm-1node"


def app_source() -> str:
    return (HERE / "shared" / "app.py").read_text()


def deployment(name: str, env: dict[str, str], *, labels: dict[str, str] | None = None,
               cause: str = "initial release") -> str:
    labels = labels or {"app": name}
    env_yaml = "".join(f"            - name: {k}\n              value: \"{v}\"\n" for k, v in env.items())
    lab = "".join(f"        {k}: {v}\n" for k, v in labels.items())
    sel = "".join(f"      {k}: {v}\n" for k, v in labels.items())
    return f"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: {NS}
  annotations:
    kubernetes.io/change-cause: "{cause}"
spec:
  replicas: 2
  selector:
    matchLabels:
{sel}  template:
    metadata:
      labels:
{lab}    spec:
      containers:
        - name: app
          image: {IMAGE}
          command: ["python", "-u", "/app/app.py"]
          ports:
            - containerPort: 8080
          env:
{env_yaml}          readinessProbe:
            httpGet: {{path: /healthz, port: 8080}}
            periodSeconds: 3
          resources:
            requests: {{cpu: 20m, memory: 32Mi}}
            limits: {{cpu: 200m, memory: 64Mi}}
          volumeMounts:
            - {{name: app, mountPath: /app}}
      volumes:
        - name: app
          configMap: {{name: shop-app}}
"""


def service(name: str, selector: dict[str, str], node_port: int | None = None) -> str:
    sel = "".join(f"    {k}: {v}\n" for k, v in selector.items())
    np = f"\n      nodePort: {node_port}" if node_port else ""
    typ = "NodePort" if node_port else "ClusterIP"
    return f"""apiVersion: v1
kind: Service
metadata:
  name: {name}
  namespace: {NS}
spec:
  type: {typ}
  selector:
{sel}  ports:
    - port: 8080
      targetPort: 8080{np}
"""


PROBE = r"""#!/bin/sh
# probe [N]: send N requests (default 20) to the shop and count status codes and the slowest time.
N="${1:-20}"
IP="$(hostname -I | awk '{print $1}')"
i=0; : > /tmp/probe.out
while [ "$i" -lt "$N" ]; do
  curl -s -o /dev/null -m 5 -w '%{http_code} %{time_total}\n' "http://$IP:30080/api/order" >> /tmp/probe.out || echo "000 5" >> /tmp/probe.out
  i=$((i+1))
done
awk '{c[$1]++; if ($2>m) m=$2} END {for (k in c) printf "HTTP %s: %d\n", (k=="000" ? "no answer" : k), c[k]; printf "slowest: %.2fs\n", m}' /tmp/probe.out
"""

PROBE_CHECK = r"""
# passes only when every request answered 200 within the limit (seconds)
probe_ok() {
  LIMIT="$1"
  IP="$(hostname -I | awk '{print $1}')"
  i=0
  while [ "$i" -lt 20 ]; do
    out="$(curl -s -o /dev/null -m 5 -w '%{http_code} %{time_total}' "http://$IP:30080/api/order")" || return 1
    code="${out% *}"; t="${out#* }"
    [ "$code" = "200" ] || return 1
    awk -v t="$t" -v l="$LIMIT" 'BEGIN {exit !(t < l)}' || return 1
    i=$((i+1))
  done
}
"""


def background(manifests: list[str], after: str = "") -> str:
    """Runs in the background while the intro shows: install the shop, then the fault."""
    docs = "\n---\n".join(manifests)
    app = app_source()
    return f"""#!/bin/bash
# Set up the shop in namespace {NS}. Only this namespace is touched.
set -e
kubectl create namespace {NS} --dry-run=client -o yaml | kubectl apply -f -
cat > /tmp/app.py <<'APP_EOF'
{app}APP_EOF
kubectl -n {NS} create configmap shop-app --from-file=app.py=/tmp/app.py --dry-run=client -o yaml | kubectl apply -f -
cat <<'YAML_EOF' | kubectl apply -f -
{docs}YAML_EOF
cat > /usr/local/bin/probe <<'PROBE_EOF'
{PROBE}PROBE_EOF
chmod +x /usr/local/bin/probe
kubectl -n {NS} rollout status deploy --timeout=240s
{after}touch /tmp/.shop-ready
"""


FOREGROUND = """#!/bin/bash
echo "Setting up the shop (about a minute)..."
while [ ! -f /tmp/.shop-ready ]; do sleep 2; done
echo "Ready. Run: probe"
"""


def verify(body: str) -> str:
    return "#!/bin/bash\n" + PROBE_CHECK + body


SCENARIOS = {
    "bad-deploy": {
        "title": "A bad deploy",
        "description": "Errors start right after a release. Find the change and roll it back.",
        "manifests": [deployment("orders", {"VERSION": "v1"}), service("orders", {"app": "orders"}, 30080)],
        "after": (
            "sleep 5\n"
            f"kubectl -n {NS} set env deploy/orders VERSION=v2 ERROR_RATE=0.6\n"
            f"kubectl -n {NS} annotate deploy/orders kubernetes.io/change-cause='v2: new pricing code' --overwrite\n"
            f"kubectl -n {NS} rollout status deploy/orders --timeout=240s\n"),
        "intro": """# A bad deploy

The `orders` service in namespace `shop` was released a few minutes ago. Since then,
customers see errors.

You will:

1. confirm the symptom,
2. find the release that brought it,
3. roll it back and prove the service is healthy.

The shop is being set up in the background. Wait for **Ready** in the terminal.
""",
        "steps": [
            ("See the symptom", """Send twenty requests and count the answers:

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
""", None),
            ("Find the change", """A deployment keeps its revisions:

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
""", """
want="$(kubectl -n shop get rs -l app=orders -o jsonpath='{range .items[*]}{.metadata.annotations.deployment\\.kubernetes\\.io/revision} {.spec.template.spec.containers[0].env[*].name}{"\\n"}{end}' | awk '/ERROR_RATE/ {print $1; exit}')"
[ -n "$want" ] && [ "$(tr -d ' \\n' < /root/bad-revision 2>/dev/null)" = "$want" ]
"""),
            ("Roll back", """Undo the release:

```
kubectl -n shop rollout undo deploy/orders
kubectl -n shop rollout status deploy/orders
```{{exec}}

Then prove it with a fresh probe:

```
probe
```{{exec}}

Every answer should be `HTTP 200`.
""", f"""
kubectl -n {NS} get deploy orders -o jsonpath='{{.spec.template.spec.containers[0].env[*].name}}' | grep -q ERROR_RATE && exit 1
kubectl -n {NS} rollout status deploy/orders --timeout=5s >/dev/null || exit 1
probe_ok 2
"""),
        ],
        "finish": """# Done

You found the release that brought the errors from the deployment's own history, rolled it
back, and proved the fix with fresh requests instead of trusting the rollout alone.

In a real incident, also record the change and the time you rolled back on the incident
timeline, and keep the bad release out until its cause is understood.
""",
    },
    "slow-200s": {
        "title": "Slow, but still 200",
        "description": "Every request succeeds, yet customers say the shop is slow. Find where the time goes.",
        "manifests": [
            deployment("orders", {"VERSION": "v1", "UPSTREAM": "http://inventory:8080"}),
            service("orders", {"app": "orders"}, 30080),
            deployment("inventory", {"VERSION": "v1"}),
            service("inventory", {"app": "inventory"}),
        ],
        "after": (
            "sleep 5\n"
            f"kubectl -n {NS} set env deploy/inventory DELAY_MS=1500\n"
            f"kubectl -n {NS} annotate deploy/inventory kubernetes.io/change-cause='tune cache warm-up' --overwrite\n"
            f"kubectl -n {NS} rollout status deploy/inventory --timeout=240s\n"),
        "intro": """# Slow, but still 200

Customers say the shop is slow. The error dashboards are green: every request answers
`HTTP 200`. An error-rate alert would never fire here.

You will measure the latency, find which service adds it, and fix it.

The shop is being set up in the background. Wait for **Ready** in the terminal.
""",
        "steps": [
            ("Measure it", """Send twenty requests and look at the slowest time, not only the codes:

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
""", """
[ "$(tr -d ' \\n' < /root/slow-service 2>/dev/null)" = "inventory" ]
"""),
            ("Find the change and fix it", """Look at what changed in the slow service:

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
""", f"""
kubectl -n {NS} get deploy inventory -o jsonpath='{{.spec.template.spec.containers[0].env[*].name}}' | grep -q DELAY_MS && exit 1
kubectl -n {NS} rollout status deploy/inventory --timeout=5s >/dev/null || exit 1
probe_ok 0.5
"""),
        ],
        "finish": """# Done

Latency is a symptom of its own: a service can answer 200 to every request and still be
broken for its users. You measured the slowest request, split the time between the two
services, and removed the change that added it.

Alert on latency (a percentile or a latency SLO), not only on errors.
""",
    },
    "traffic-blackhole": {
        "title": "A traffic blackhole",
        "description": "After a clean-up, requests stop getting answers. Find where the traffic goes.",
        "manifests": [deployment("orders", {"VERSION": "v1"}), service("orders", {"app": "orders"}, 30080)],
        "after": (
            "sleep 5\n"
            f"kubectl -n {NS} patch service orders --type merge -p '{{\"spec\":{{\"selector\":{{\"app\":\"order\"}}}}}}'\n"
            f"kubectl -n {NS} annotate service orders shop/last-change='label clean-up' --overwrite\n"),
        "intro": """# A traffic blackhole

Someone tidied up the labels in namespace `shop`. Since then, requests to the shop get
no answer at all. The pods look healthy.

You will find where the traffic goes and send it back to the pods.

The shop is being set up in the background. Wait for **Ready** in the terminal.
""",
        "steps": [
            ("Follow the traffic", """Probe the shop:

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
""", """
[ "$(tr -d ' \\n' < /root/empty-service 2>/dev/null)" = "orders" ]
"""),
            ("Send it back", """Compare the Service's selector with the pods' labels:

```
kubectl -n shop get service orders -o jsonpath='{.spec.selector}'; echo
```{{exec}}

Fix the selector so it matches the pods' `app` label again, for example with
`kubectl -n shop edit service orders`, then probe. Every answer should be `HTTP 200`.
""", f"""
[ -n "$(kubectl -n {NS} get endpointslices -l kubernetes.io/service-name=orders -o jsonpath='{{.items[*].endpoints[*].addresses[*]}}')" ] || exit 1
probe_ok 2
"""),
        ],
        "finish": """# Done

A Service whose selector matches nothing still exists, still has an address and still
accepts connections, so nothing looks broken until you look at its endpoints. You followed
the traffic from the client to the Service to the pods and found where it stopped.

Alert on a Service with no ready endpoints, and on traffic that drops to zero.
""",
    },
}


def build() -> dict[str, str]:
    """{relative path: content} for every scenario file."""
    out: dict[str, str] = {}
    for key, s in SCENARIOS.items():
        steps = []
        for i, (title, text, check) in enumerate(s["steps"], 1):
            step = {"title": title, "text": f"step{i}/text.md"}
            out[f"{key}/step{i}/text.md"] = text
            if check:
                step["verify"] = f"step{i}/verify.sh"
                out[f"{key}/step{i}/verify.sh"] = verify(check)
            steps.append(step)
        index = {"title": s["title"], "description": s["description"],
                 "details": {"intro": {"text": "intro.md", "background": "background.sh", "foreground": "foreground.sh"},
                             "steps": steps, "finish": {"text": "finish.md"}},
                 "backend": {"imageid": IMAGEID}}
        out[f"{key}/index.json"] = json.dumps(index, indent=2) + "\n"
        out[f"{key}/intro.md"] = s["intro"]
        out[f"{key}/finish.md"] = s["finish"]
        out[f"{key}/background.sh"] = background(s["manifests"], s["after"])
        out[f"{key}/foreground.sh"] = FOREGROUND
    return out


if __name__ == "__main__":
    for rel, text in build().items():
        p = HERE / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        if p.suffix == ".sh":
            p.chmod(0o755)
    print(f"wrote {len(build())} files")
