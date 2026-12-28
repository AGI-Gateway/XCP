#!/usr/bin/env bash
# Install the production chart on a throwaway Kubernetes cluster and use it.
#
# Rendering a chart shows that it is valid. Only running it shows that the image
# starts on a read-only disk, that the volume can be written, that certificates
# reach the gateway, and that the network rules really stop something.
#
# Needs docker, kind, kubectl, helm, and this repo's Python requirements.
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD"
D=$(mktemp -d) CLUSTER=xcp-trial REG=xcp-trial-registry
say() { printf '\n== %s\n' "$*"; }
cleanup() {
  code=$?
  if [ $code -ne 0 ]; then
    say "FAILED — what the cluster looked like"
    kubectl get pods,pvc,networkpolicy -A -o wide || true
    kubectl get events -A --sort-by=.lastTimestamp | tail -25 || true
    kubectl logs -l app=xcp-gateway --all-containers --prefix --tail=60 || true
    kubectl -n tools logs deploy/redis --tail=20 || true
    kubectl -n tools logs deploy/desk --tail=20 || true
  fi
  kind delete cluster --name $CLUSTER >/dev/null 2>&1 || true
  docker rm -f $REG >/dev/null 2>&1 || true
  rm -rf "$D"
  exit $code
}
trap cleanup EXIT

say "Build the image, and give it a digest to install by"
docker run -d --name $REG -p 127.0.0.1:5001:5000 registry:2 >/dev/null
docker build -q -t localhost:5001/xcp:trial .
docker push -q localhost:5001/xcp:trial
IMAGE=$(docker inspect --format '{{index .RepoDigests 0}}' localhost:5001/xcp:trial)
echo "$IMAGE"

say "Start a cluster that can pull it"
cat > "$D/kind.yaml" <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
YAML
kind create cluster --name $CLUSTER --config "$D/kind.yaml" --wait 120s
docker network connect kind $REG
for n in $(kind get nodes --name $CLUSTER); do
  docker exec "$n" mkdir -p /etc/containerd/certs.d/localhost:5001
  printf '[host."http://%s:5000"]\n' $REG |
    docker exec -i "$n" cp /dev/stdin /etc/containerd/certs.d/localhost:5001/hosts.toml
done
# Kubernetes' strictest pod rules, so the chart has to satisfy them.
kubectl label namespace default pod-security.kubernetes.io/enforce=restricted
kubectl version

say "Keys, certificates, approved tools"
python scripts/trial_workload.py prepare "$D" "${IMAGE%@*}" "${IMAGE#*@}"
kubectl create configmap xcp-files --from-file="$D/policy.txt" --from-file="$D/tools.json"
kubectl create secret generic xcp-admin --from-file=token="$D/token"
kubectl create secret generic xcp-node --from-file=key="$D/node"
kubectl create secret generic xcp-siem --from-file=token="$D/token"
kubectl create secret generic xcp-tls --from-file="$D/ca.crt" --from-file="$D/tls.crt" --from-file="$D/tls.key"

pod() { # name namespace labels secret mode
  cat <<YAML
    metadata: {labels: {$3}}
    spec:
      restartPolicy: ${6:-Always}
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: $1
          image: $IMAGE
          command: [python, /trial/trial_workload.py, $5]
          env: [{name: TOKEN, value: "$(cat "$D/token")"}]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
          volumeMounts: [{name: code, mountPath: /trial}, {name: pki, mountPath: /pki}]
      volumes: [{name: code, configMap: {name: trial}}, {name: pki, secret: {secretName: $4}}]
YAML
}
kubectl create namespace tools
for ns in default tools; do
  kubectl -n $ns create configmap trial --from-file=scripts/trial_workload.py
done
kubectl -n tools create secret generic desk --from-file="$D/desk.crt" --from-file="$D/desk.key"
kubectl create secret generic agent --from-file="$D/ca.crt" --from-file="$D/agent.crt" \
  --from-file="$D/agent.key" --from-file="$D/agent.json"
{ cat <<'YAML'
apiVersion: v1
kind: Service
metadata: {name: desk, namespace: tools}
spec: {selector: {app: desk}, ports: [{name: tool, port: 9001}, {name: siem, port: 8443}, {name: other, port: 9002, targetPort: 9001}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: desk, namespace: tools}
spec:
  selector: {matchLabels: {app: desk}}
  template:
YAML
  pod desk tools "app: desk" desk desk; } | kubectl apply -f -
kubectl -n tools rollout status deploy/desk --timeout=120s

say "Install the chart"
helm install xcp deploy/helm -f deploy/helm/values-production.yaml -f "$D/values.yaml" --wait --timeout 4m
kubectl get pods,pvc,networkpolicy

say "An agent uses it"
job() { # name labels [mode]
  { printf 'apiVersion: batch/v1\nkind: Job\nmetadata: {name: %s}\nspec:\n  backoffLimit: 0\n  template:\n' "$1"
    pod "$1" default "$2" agent "${3:-agent}" Never; } | kubectl apply -f - >/dev/null
}
job friend 'xcp-client: "yes"'
finish() { kubectl wait --for=condition=complete "job/$1" --timeout=90s || { kubectl logs "job/$1"; exit 1; }; kubectl logs "job/$1"; }
finish friend

say "A pod nobody named cannot connect"
job stranger 'who: stranger'
kubectl wait --for=condition=failed job/stranger --timeout=120s
kubectl logs job/stranger | tail -1 | tee "$D/stranger"
grep -qi "connecttimeout\|connecterror\|timed out" "$D/stranger"

in_gateway() { kubectl exec deploy/xcp-gateway -c gateway -- python -c "$1"; }
say "The gateway reaches what it was given and nothing else"
in_gateway "
import socket
socket.create_connection(('desk.tools.svc.cluster.local', 9001), 5); print('ok   its tools')
for what, at in (('the Kubernetes API', ('kubernetes.default.svc.cluster.local', 443)), ('the internet', ('1.1.1.1', 443))):
    try: socket.create_connection(at, 5)
    except OSError as e: print('ok   not', what, '-', e)
    else: raise SystemExit('FAIL reached ' + what)
import os
assert not os.path.exists('/var/run/secrets/kubernetes.io'), 'a Kubernetes token is mounted'
try: open('/app/x', 'w')
except OSError as e: print('ok   the disk is read-only -', e)
else: raise SystemExit('FAIL wrote to the image')
"

records() { kubectl -n tools exec deploy/desk -- python -c "
import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:9001/').read().decode())"; }
say "The security tool has the records"
for _ in $(seq 20); do records > "$D/sent.json"; grep -q '"refusal"' "$D/sent.json" && break; sleep 1; done
python - "$D/sent.json" <<'PY'
import collections, json, sys
r = json.load(open(sys.argv[1]))
k = collections.Counter(x["kind"] for x in r)
print(dict(k))
assert {"call", "result", "refusal"} <= set(k) and not {"journal-altered", "journal-replaced"} & set(k)
PY

say "The journal and a revocation survive a restart"
job revoke 'xcp-client: "yes"' revoke
finish revoke
kubectl rollout restart deploy/xcp-gateway
kubectl rollout status deploy/xcp-gateway --timeout=180s
python -c "
import json,sys; r=[x for x in json.load(open(sys.argv[1])) if 'hash' in x]; print(json.dumps(r[-1]))" "$D/sent.json" > "$D/last.json"
kubectl exec -i deploy/xcp-gateway -c gateway -- python -c "
import json, sys
from telemetry.journal import verify
bad = verify('/var/lib/xcp/journal.jsonl', json.load(sys.stdin))
print(bad or 'ok   intact'); sys.exit(bool(bad))" < "$D/last.json"
job revoked 'xcp-client: "yes"' revoked
finish revoked

say "Two gateways that count as one"
kubectl create secret generic xcp-redis --from-file=url="$D/redis-url"
kubectl -n tools create secret generic redis --from-file="$D/ca.crt" \
  --from-file="$D/redis.crt" --from-file="$D/redis.key" --from-file=password="$D/redis-password"
kubectl apply -f - <<'YAML'
apiVersion: v1
kind: Service
metadata: {name: redis, namespace: tools}
spec: {selector: {app: redis}, ports: [{port: 6379}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: redis, namespace: tools}
spec:
  selector: {matchLabels: {app: redis}}
  template:
    metadata: {labels: {app: redis}}
    spec:
      securityContext: {runAsNonRoot: true, runAsUser: 999}
      containers:
        - name: redis
          image: redis:8-alpine
          env: [{name: PASSWORD, valueFrom: {secretKeyRef: {name: redis, key: password}}}]
          args: [--port, "0", --tls-port, "6379", --tls-auth-clients, "no",
                 --tls-cert-file, /pki/redis.crt, --tls-key-file, /pki/redis.key,
                 --tls-ca-cert-file, /pki/ca.crt, --requirepass, $(PASSWORD),
                 --maxmemory-policy, noeviction, --appendonly, "yes"]
          readinessProbe: {tcpSocket: {port: 6379}}
          volumeMounts: [{name: pki, mountPath: /pki}, {name: data, mountPath: /data}]
      volumes: [{name: pki, secret: {secretName: redis}}, {name: data, emptyDir: {}}]
YAML
kubectl -n tools rollout status deploy/redis --timeout=120s
helm upgrade xcp deploy/helm -f deploy/helm/values-production.yaml -f "$D/values.yaml" \
  --set gateway.replicas=2 --set sharedState.secretName=xcp-redis --wait --timeout 5m
kubectl rollout status statefulset/xcp-gateway --timeout=240s
kubectl wait --for=delete pod -l app=xcp-gateway,pod-template-hash --timeout=120s
kubectl get pods,pvc
ip() { kubectl get pod "xcp-gateway-$1" -o jsonpath='{.status.podIP}'; }
job replicas 'xcp-client: "yes"' "replicas, \"$(ip 0)\", \"$(ip 1)\""
finish replicas
for _ in $(seq 20); do records > "$D/sent.json"; grep -q 'xcp-gateway-1' "$D/sent.json" && break; sleep 1; done
python - "$D/sent.json" <<'PY'
import json, sys
names = {x.get("gateway") for x in json.load(open(sys.argv[1]))}
print(sorted(filter(None, names)))
assert {"xcp.default/xcp-gateway-0", "xcp.default/xcp-gateway-1"} <= names
PY
kubectl delete pod xcp-gateway-0 --wait
kubectl rollout status statefulset/xcp-gateway --timeout=180s
job rejoined 'xcp-client: "yes"' revoked
finish rejoined

say "The trial install works"
