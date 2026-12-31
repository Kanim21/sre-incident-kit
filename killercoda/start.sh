#!/bin/bash
# Start the kit on a Killercoda Kubernetes playground: installs it, sets up the small lab,
# and runs the webhook receiver and the Incident Console. Paste into the playground's terminal:
#   curl -fsSL https://raw.githubusercontent.com/Kanim21/sre-incident-kit/main/killercoda/start.sh | bash
# Use it only on a throwaway cluster. It changes the cluster kubectl points at.
set -euo pipefail
REPO="${SRE_KIT_REPO:-https://github.com/Kanim21/sre-incident-kit.git}"
DIR="${SRE_KIT_DIR:-$HOME/sre-incident-kit}"
HOST_FILE="${SRE_KIT_HOST_FILE:-/etc/killercoda/host}"
BIN="${SRE_KIT_BIN:-/usr/local/bin}"

[ -f "$HOST_FILE" ] || { echo "This isn't a Killercoda terminal ($HOST_FILE is missing). Nothing was changed."; exit 1; }
CTX="$(kubectl config current-context)"

echo "1/4 Installing the kit..."
command -v uv >/dev/null || { curl -LsSf https://astral.sh/uv/install.sh | sh >/dev/null 2>&1; export PATH="$HOME/.local/bin:$PATH"; }
if [ -d "$DIR/.git" ]; then git -C "$DIR" pull -q --ff-only; else git clone -q --depth 1 "$REPO" "$DIR"; fi
cd "$DIR"
[ -d .venv ] || uv venv -q --python 3.12 .venv
uv pip install -q --python .venv/bin/python -e .

export SRE_KIT_HOME="$DIR/.sre-kit"
export SRE_KIT_CONFIG="$DIR/deploy/detection-pack/lab/sre-kit-killercoda.yaml"
mkdir -p "$SRE_KIT_HOME"
ENV_FILE="$SRE_KIT_HOME/killercoda.env"
if [ ! -f "$ENV_FILE" ]; then
  (umask 077; { echo "SRE_KIT_DASHBOARD_TOKEN=$(openssl rand -hex 12)"; echo "SRE_KIT_WEBHOOK_TOKEN=$(openssl rand -hex 24)"; } > "$ENV_FILE")
fi
set -a; . "$ENV_FILE"; set +a

echo "2/4 Setting up the practice service and Prometheus (up to five minutes)..."
.venv/bin/sre-kit lab up --profile killercoda --context "$CTX" --confirm "disposable cluster"

echo "3/4 Starting the kit..."
URL="$(sed 's/PORT/8000/g' "$HOST_FILE")"
[ -f "$SRE_KIT_HOME/pids" ] && xargs -r kill < "$SRE_KIT_HOME/pids" 2>/dev/null || true
nohup .venv/bin/sre-kit serve --host 0.0.0.0 --port 8080 > "$SRE_KIT_HOME/serve.log" 2>&1 < /dev/null &
echo $! > "$SRE_KIT_HOME/pids"
nohup .venv/bin/sre-kit ui --host 0.0.0.0 --allow-host "$URL" > "$SRE_KIT_HOME/ui.log" 2>&1 < /dev/null &
echo $! >> "$SRE_KIT_HOME/pids"

# short commands for the terminal
printf '#!/bin/bash\ncd %q && exec .venv/bin/sre-kit lab break "${1:?name a signal: errors, latency, traffic, saturation, canary, probes}" --profile killercoda --context %q --state-dir %q --confirm "disposable cluster"\n' "$DIR" "$CTX" "$SRE_KIT_HOME" > "$BIN/kit-break"
printf '#!/bin/bash\ncd %q && exec .venv/bin/sre-kit lab restore --profile killercoda --context %q --state-dir %q --confirm "disposable cluster"\n' "$DIR" "$CTX" "$SRE_KIT_HOME" > "$BIN/kit-restore"
chmod +x "$BIN/kit-break" "$BIN/kit-restore"

ok=""
for _ in $(seq 30); do curl -fs -o /dev/null http://127.0.0.1:8000/healthz && { ok=1; break; }; sleep 1; done
[ -n "$ok" ] || { echo "The console didn't start:"; tail -20 "$SRE_KIT_HOME/ui.log"; exit 1; }

cat <<DONE
4/4 Ready.

  Open:   $URL
  Token:  $SRE_KIT_DASHBOARD_TOKEN

  Break something:  kit-break errors
  Put it back:      kit-restore
DONE
