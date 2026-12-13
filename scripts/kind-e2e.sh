#!/usr/bin/env bash
# End-to-end test on a real Kubernetes API server (kind): the restricted Pod
# Security Standard is enforced on the namespace, so a successful rollout
# proves the hardening; then DNS, metrics, disruption and a ConfigMap update.
set -euo pipefail
CLUSTER=${CLUSTER:-gslbd-e2e}
CTX=kind-$CLUSTER
k() { kubectl --context "$CTX" -n gslbd "$@"; }
# Port-forwards left over from an interrupted run would answer for us.
pkill -f "kubectl --context $CTX -n gslbd port-forward" 2>/dev/null || true
retry() { for _ in $(seq 1 30); do "$@" && return 0; sleep 1; done; "$@"; }

kind get clusters 2>/dev/null | grep -qx "$CLUSTER" || kind create cluster --name "$CLUSTER" --wait 180s
docker build -q -t gslbd:dev . >/dev/null
kind load docker-image gslbd:dev --name "$CLUSTER" >/dev/null
kubectl --context "$CTX" apply -f deploy/kubernetes/gslbd.yaml >/dev/null
k rollout status deployment/gslbd --timeout=180s
echo "--- pods admitted under pod-security.kubernetes.io/enforce=restricted:"
k get pods -o custom-columns=NAME:.metadata.name,READY:.status.containerStatuses[0].ready,UID:.spec.securityContext.runAsUser,RO:.spec.containers[0].securityContext.readOnlyRootFilesystem

PF_LOG=$(mktemp)
k port-forward svc/gslbd 25353:53 >"$PF_LOG" 2>&1 & PF=$!
POD=$(k get pods -o jsonpath='{.items[0].metadata.name}')
k port-forward "pod/$POD" 29353:9353 >>"$PF_LOG" 2>&1 & PF2=$!
trap 'kill $PF $PF2 2>/dev/null || true; pkill -f "kubectl --context $CTX -n gslbd port-forward" 2>/dev/null || true' EXIT
echo "--- DNS over TCP through the Service:"
retry sh -c 'dig @127.0.0.1 -p 25353 +tcp +short +time=1 +tries=1 app.gslb.example.com A | grep -Eq "^[0-9]+[.]"' || { echo "port-forward log:"; cat "$PF_LOG"; exit 1; }
dig @127.0.0.1 -p 25353 +tcp +short app.gslb.example.com A
echo "--- probes and metrics:"
retry curl -fsS localhost:29353/readyz; curl -fsS localhost:29353/healthz
curl -fsS localhost:29353/metrics | grep -c '^gslb_' | xargs echo "gslb series:"

echo "--- disruption: delete a pod; the PDB keeps 2 available, the Deployment replaces it"
k delete pod "$POD" --wait=false >/dev/null
k rollout status deployment/gslbd --timeout=120s
test "$(k get pdb gslbd -o jsonpath='{.status.currentHealthy}')" -ge 2

echo "--- ConfigMap update applies without a restart (lifecycle.watch_interval):"
kill $PF 2>/dev/null || true
k get configmap gslbd -o yaml | sed 's/198.51.100.10/203.0.113.77/' | kubectl --context "$CTX" apply -f - >/dev/null
# A fresh local port: the old forwarder may still hold 25353, and its pod
# may be the one deleted above.
k port-forward svc/gslbd 25354:53 >>"$PF_LOG" 2>&1 & PF=$!
for i in $(seq 1 120); do   # kubelet syncs ConfigMaps within ~60-90 s, then a 10 s watch tick
  if dig @127.0.0.1 -p 25354 +tcp +short app.gslb.example.com A 2>/dev/null | grep -q 203.0.113.77; then
    echo "new backend served after ${i}s"; break
  fi
  sleep 1
  test "$i" -lt 120 || { echo "ConfigMap update not applied"; cat "$PF_LOG"; exit 1; }
done
restarts=$(k get pods -o jsonpath='{range .items[*]}{.status.containerStatuses[0].restartCount}{"\n"}{end}' | sort -n | tail -1)
echo "max container restarts: $restarts"
test "$restarts" = 0
echo "kind e2e: OK"
[ "${KEEP:-0}" = 1 ] || kind delete cluster --name "$CLUSTER" >/dev/null
