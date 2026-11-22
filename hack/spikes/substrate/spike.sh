#!/usr/bin/env bash
set -euo pipefail

# Reproducible W0-P04 OpenClaw-on-Agent-Substrate spike runner.
# Assumes `kind-substrate` cluster is running with `ate-system` v1.0.1 deployed
# and `kubectl-ate` is in PATH (or passed via KUBECTL_ATE=/path/to/kubectl-ate).

CTX="${KUBE_CONTEXT:-kind-substrate}"
ATESPACE="${ATESPACE:-kubeclaw-spike}"
ACTOR="${ACTOR_NAME:-openclaw-spike}"
KUBECTL_ATE="${KUBECTL_ATE:-kubectl-ate}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v "${KUBECTL_ATE}" >/dev/null 2>&1; then
  echo "error: ${KUBECTL_ATE} not found (set KUBECTL_ATE or install cmd/kubectl-ate)" >&2
  exit 1
fi

cleanup() {
  if [[ -n "${PROXY_PID:-}" ]]; then
    kill "${PROXY_PID}" 2>/dev/null || true
    wait "${PROXY_PID}" 2>/dev/null || true
  fi
  "${KUBECTL_ATE}" --context "${CTX}" delete actor "${ACTOR}" -a "${ATESPACE}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "=== 1. Apply WorkerPool (${CTX}) ==="
kubectl --context "${CTX}" apply -f "${SCRIPT_DIR}/workerpool.yaml"
kubectl --context "${CTX}" -n kubeclaw-spike rollout status deploy/openclaw-pool --timeout=180s

echo "=== 2. Ensure Atespace and ActorTemplate ==="
"${KUBECTL_ATE}" --context "${CTX}" create atespace "${ATESPACE}" 2>/dev/null || true
"${KUBECTL_ATE}" --context "${CTX}" create actor-template -f "${SCRIPT_DIR}/actor-template.yaml" 2>/dev/null || true

for i in $(seq 1 36); do
  tpl_out="$("${KUBECTL_ATE}" --context "${CTX}" get actor-template openclaw -a "${ATESPACE}")"
  if echo "${tpl_out}" | grep -q "${ATESPACE}"; then
    if "${KUBECTL_ATE}" --context "${CTX}" get actor-template openclaw -a "${ATESPACE}" -o yaml | grep -q "goldenTag:"; then
      echo "Golden snapshot ready (poll ${i})"
      break
    fi
  fi
  sleep 5
done

echo "=== 3. Create and Resume Actor (${ACTOR}) ==="
"${KUBECTL_ATE}" --context "${CTX}" delete actor "${ACTOR}" -a "${ATESPACE}" >/dev/null 2>&1 || true
"${KUBECTL_ATE}" --context "${CTX}" create actor "${ACTOR}" -a "${ATESPACE}" --template openclaw
/usr/bin/time -p "${KUBECTL_ATE}" --context "${CTX}" resume actor "${ACTOR}" -a "${ATESPACE}"

echo "=== 4. Verify HTTP + WebSocket Reachability via atenet-router ==="
"${KUBECTL_ATE}" --context "${CTX}" proxy actor "${ACTOR}" -a "${ATESPACE}" 18789:18789 >/tmp/w0p04-spike-proxy.log 2>&1 &
PROXY_PID=$!
for i in $(seq 1 40); do
  if curl -sf http://127.0.0.1:18789/healthz >/dev/null; then
    break
  fi
  sleep 0.25
done
curl -sf http://127.0.0.1:18789/healthz
echo ""
node "${SCRIPT_DIR}/ws-probe.mjs" ws://127.0.0.1:18789 spike-ephemeral-gateway-token
kill "${PROXY_PID}" 2>/dev/null || true
wait "${PROXY_PID}" 2>/dev/null || true
unset PROXY_PID

echo "=== 5. Suspend + Node-Local Resume ==="
/usr/bin/time -p "${KUBECTL_ATE}" --context "${CTX}" suspend actor "${ACTOR}" -a "${ATESPACE}"
/usr/bin/time -p "${KUBECTL_ATE}" --context "${CTX}" resume actor "${ACTOR}" -a "${ATESPACE}"

echo "=== 6. Revert + Delete Actor ==="
"${KUBECTL_ATE}" --context "${CTX}" revert actor "${ACTOR}" -a "${ATESPACE}"
"${KUBECTL_ATE}" --context "${CTX}" delete actor "${ACTOR}" -a "${ATESPACE}"
"${KUBECTL_ATE}" --context "${CTX}" get workers
