#!/bin/bash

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

want="$(kubectl -n shop get rs -l app=orders -o jsonpath='{range .items[*]}{.metadata.annotations.deployment\.kubernetes\.io/revision} {.spec.template.spec.containers[0].env[*].name}{"\n"}{end}' | awk '/ERROR_RATE/ {print $1; exit}')"
[ -n "$want" ] && [ "$(tr -d ' \n' < /root/bad-revision 2>/dev/null)" = "$want" ]
