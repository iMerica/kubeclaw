#!/usr/bin/env bash
set -euo pipefail

# Execute the W0-P05 gVisor compatibility spike against an isolated kind cluster.
# Cleans up the test namespace on exit unless KEEP_NS=1 is set.

KUBE_CONTEXT="${KUBE_CONTEXT:-kind-w0-p05-gvisor}"
NS="w0-p05-gvisor-test"
KEEP_NS="${KEEP_NS:-0}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

cleanup() {
  if [ "${KEEP_NS}" = "1" ]; then
    echo "KEEP_NS=1 set; leaving namespace ${NS}"
    return 0
  fi
  kubectl --context "${KUBE_CONTEXT}" delete namespace "${NS}" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> 0. Fail-closed preflight check: RuntimeClass 'gvisor'"
kubectl --context "${KUBE_CONTEXT}" get runtimeclass gvisor
kubectl --context "${KUBE_CONTEXT}" get nodes -o wide

echo "==> 1. Deploy OpenClaw + PVC + Browser/CDP pods under runtimeClassName: gvisor"
kubectl --context "${KUBE_CONTEXT}" delete namespace "${NS}" --ignore-not-found --wait=true >/dev/null 2>&1 || true
kubectl --context "${KUBE_CONTEXT}" apply -f "${SCRIPT_DIR}/test-workloads.yaml"
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" wait --for=condition=Ready pod/gvisor-openclaw --timeout=90s

echo "==> 2. Verify Sentry kernel, OpenClaw health, readOnlyRootFilesystem, inotify, and git"
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" exec gvisor-openclaw -- sh -c '
set -eu
uname -a | grep -q "gvisor"
dmesg | grep -q "Starting gVisor"
node /app/dist/index.js health
if touch /usr/ro-test 2>/dev/null; then
  echo "ERROR: readOnlyRootFilesystem failed" >&2
  exit 1
fi
printf "pvc-ok\n" > /home/node/.openclaw/pvc-check.txt
ln -s /home/node/.openclaw/pvc-check.txt /home/node/.openclaw/pvc-link.txt
mkfifo /tmp/spike.fifo
node -e "
const fs = require(\"fs\");
const ev = [];
const w = fs.watch(\"/workspace\", (e, f) => ev.push(e + \":\" + f));
fs.writeFileSync(\"/workspace/w.txt\", \"1\");
setTimeout(() => { w.close(); if (!ev.length) process.exit(1); console.log(\"inotify ok:\", ev.length); }, 200);
"
mkdir -p /workspace/repo /home/node/.openclaw/git-pvc
for d in /workspace/repo /home/node/.openclaw/git-pvc; do
  git -C "$d" init -b main >/dev/null
  git -C "$d" config user.name "gvisor"
  git -C "$d" config user.email "gvisor@kubeclaw.local"
  echo "ok" > "$d/f.txt"
  git -C "$d" add f.txt
  git -C "$d" commit -m "init" >/dev/null
done
'

echo "==> 3. Verify DNS, HTTP, and WebSocket between gVisor pods"
kubectl --context "${KUBE_CONTEXT}" apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: gvisor-net-client
  namespace: w0-p05-gvisor-test
spec:
  runtimeClassName: gvisor
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: client
      image: ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1
      imagePullPolicy: IfNotPresent
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      command: ["node", "-e"]
      args:
        - |
          const dns = require("dns");
          const http = require("http");
          const crypto = require("crypto");
          (async () => {
            await dns.promises.lookup("gvisor-openclaw-svc.w0-p05-gvisor-test.svc.cluster.local");
            const res = await new Promise((resolve, reject) => {
              http.get("http://gvisor-openclaw-svc:18789/", (r) => resolve(r.statusCode)).on("error", reject);
            });
            if (res !== 200) throw new Error("unexpected HTTP status " + res);
            await new Promise((resolve, reject) => {
              const req = http.request({
                host: "gvisor-openclaw-svc", port: 18789, path: "/",
                headers: { Connection: "Upgrade", Upgrade: "websocket", "Sec-WebSocket-Key": crypto.randomBytes(16).toString("base64"), "Sec-WebSocket-Version": "13" }
              });
              req.on("upgrade", (r, sock) => { sock.destroy(); resolve(); });
              req.on("error", reject);
              req.end();
            });
            console.log("DNS + HTTP 200 + WS 101 OK");
          })().catch((e) => { console.error(e); process.exit(1); });
EOF
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" wait --for=jsonpath='{.status.phase}'=Succeeded pod/gvisor-net-client --timeout=60s
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" logs gvisor-net-client

echo "==> 4. Verify Chromium 159 WITH internal sandbox (no --no-sandbox) + CDP Broker sidecar"
for _ in $(seq 1 30); do
  term="$(kubectl --context "${KUBE_CONTEXT}" -n "${NS}" get pod gvisor-browser-broker-proof -o jsonpath='{.status.containerStatuses[?(@.name=="cdp-probe")].state.terminated.reason}' 2>/dev/null || true)"
  if [ -n "${term}" ]; then break; fi
  sleep 1
done
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" logs gvisor-browser-broker-proof -c cdp-probe | grep -q "gvisor-159-cdp-sandbox-ok"
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" logs gvisor-browser-broker-proof -c cdp-probe

echo "==> 5. Verify fail-closed rejection on missing RuntimeClass"
if kubectl --context "${KUBE_CONTEXT}" -n "${NS}" apply -f - >/dev/null 2>&1 <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: missing-rc-test
spec:
  runtimeClassName: gvisor-missing
  containers:
    - name: test
      image: docker.io/library/busybox:latest
EOF
then
  echo "ERROR: missing RuntimeClass was unexpectedly admitted" >&2
  exit 1
fi
echo "OK: missing RuntimeClass rejected fail-closed"
