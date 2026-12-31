#!/bin/bash
# Set up the shop in namespace shop. Only this namespace is touched.
set -e
kubectl create namespace shop --dry-run=client -o yaml | kubectl apply -f -
cat > /tmp/app.py <<'APP_EOF'
# A tiny HTTP service for the scenarios: GET /api/order and /healthz.
# Behaviour comes from environment variables, so a "bad deploy" is just a new env value.
import os, random, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ERROR_RATE = float(os.environ.get("ERROR_RATE", "0"))
DELAY_MS = int(os.environ.get("DELAY_MS", "0"))
VERSION = os.environ.get("VERSION", "v1")
UPSTREAM = os.environ.get("UPSTREAM", "")  # e.g. http://inventory:8080


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/healthz":
            return self.reply(200, "ok")
        if self.path.startswith("/api/order"):
            if UPSTREAM:
                try:
                    urllib.request.urlopen(UPSTREAM + "/api/order", timeout=10).read()
                except Exception as e:  # noqa: BLE001 - the upstream failed: say so
                    return self.reply(502, f"upstream failed: {type(e).__name__}")
            if DELAY_MS:
                time.sleep(DELAY_MS / 1000)
            if random.random() < ERROR_RATE:
                return self.reply(500, f"error from {VERSION}")
            return self.reply(200, f"order ok from {VERSION}")
        return self.reply(404, "not found")

    def reply(self, code, text):
        body = (text + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print("%s %s" % (self.address_string(), fmt % args), flush=True)


ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
APP_EOF
kubectl -n shop create configmap shop-app --from-file=app.py=/tmp/app.py --dry-run=client -o yaml | kubectl apply -f -
cat <<'YAML_EOF' | kubectl apply -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: orders
  namespace: shop
  annotations:
    kubernetes.io/change-cause: "initial release"
spec:
  replicas: 2
  selector:
    matchLabels:
      app: orders
  template:
    metadata:
      labels:
        app: orders
    spec:
      containers:
        - name: app
          image: python:3.12-alpine
          command: ["python", "-u", "/app/app.py"]
          ports:
            - containerPort: 8080
          env:
            - name: VERSION
              value: "v1"
            - name: UPSTREAM
              value: "http://inventory:8080"
          readinessProbe:
            httpGet: {path: /healthz, port: 8080}
            periodSeconds: 3
          resources:
            requests: {cpu: 20m, memory: 32Mi}
            limits: {cpu: 200m, memory: 64Mi}
          volumeMounts:
            - {name: app, mountPath: /app}
      volumes:
        - name: app
          configMap: {name: shop-app}

---
apiVersion: v1
kind: Service
metadata:
  name: orders
  namespace: shop
spec:
  type: NodePort
  selector:
    app: orders
  ports:
    - port: 8080
      targetPort: 8080
      nodePort: 30080

---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: inventory
  namespace: shop
  annotations:
    kubernetes.io/change-cause: "initial release"
spec:
  replicas: 2
  selector:
    matchLabels:
      app: inventory
  template:
    metadata:
      labels:
        app: inventory
    spec:
      containers:
        - name: app
          image: python:3.12-alpine
          command: ["python", "-u", "/app/app.py"]
          ports:
            - containerPort: 8080
          env:
            - name: VERSION
              value: "v1"
          readinessProbe:
            httpGet: {path: /healthz, port: 8080}
            periodSeconds: 3
          resources:
            requests: {cpu: 20m, memory: 32Mi}
            limits: {cpu: 200m, memory: 64Mi}
          volumeMounts:
            - {name: app, mountPath: /app}
      volumes:
        - name: app
          configMap: {name: shop-app}

---
apiVersion: v1
kind: Service
metadata:
  name: inventory
  namespace: shop
spec:
  type: ClusterIP
  selector:
    app: inventory
  ports:
    - port: 8080
      targetPort: 8080
YAML_EOF
cat > /usr/local/bin/probe <<'PROBE_EOF'
#!/bin/sh
# probe [N]: send N requests (default 20) to the shop and count status codes and the slowest time.
N="${1:-20}"
IP="$(hostname -I | awk '{print $1}')"
i=0; : > /tmp/probe.out
while [ "$i" -lt "$N" ]; do
  curl -s -o /dev/null -m 5 -w '%{http_code} %{time_total}\n' "http://$IP:30080/api/order" >> /tmp/probe.out || echo "000 5" >> /tmp/probe.out
  i=$((i+1))
done
awk '{c[$1]++; if ($2>m) m=$2} END {for (k in c) printf "HTTP %s: %d\n", (k=="000" ? "no answer" : k), c[k]; printf "slowest: %.2fs\n", m}' /tmp/probe.out
PROBE_EOF
chmod +x /usr/local/bin/probe
kubectl -n shop rollout status deploy --timeout=240s
sleep 5
kubectl -n shop set env deploy/inventory DELAY_MS=1500
kubectl -n shop annotate deploy/inventory kubernetes.io/change-cause='tune cache warm-up' --overwrite
kubectl -n shop rollout status deploy/inventory --timeout=240s
touch /tmp/.shop-ready
