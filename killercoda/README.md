# Killercoda scenarios

Three original practice scenarios in Killercoda's own format. Each runs on Killercoda's
one-node Kubernetes environment (`kubernetes-kubeadm-1node`) and is solved there with
`kubectl` and `curl`:

| Scenario | The fault | Solved by |
|---|---|---|
| `bad-deploy` | A release sets `ERROR_RATE=0.6`: about 60% of requests get HTTP 500 | Finding the revision in `rollout history` and rolling it back |
| `slow-200s` | A change adds 1.5 s to `inventory`: every request still answers 200 | Timing each service on its own and undoing the change |
| `traffic-blackhole` | A label "clean-up" points the Service at `app: order`: no endpoints | Comparing the selector with the pods' labels and fixing it |

Each has `index.json`, an intro, a setup script (`background.sh`, with `foreground.sh`
waiting for it), steps, a verification script per step that checks something, and a finish
page. Setup touches only namespace `shop`. The image is `python:3.12-alpine` running the
small service in `shared/app.py`.

The files are generated: edit `build.py` or `shared/app.py`, then run
`python3 killercoda/build.py`. A test checks the committed files match.

To use them, put this folder in a Git repository connected to your Killercoda creator
account (see https://killercoda.com/creators). They have not been run on Killercoda from
here; see DECISIONS.md for which format details were confirmed.
