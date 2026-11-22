#!/usr/bin/env bash
set -euo pipefail

# Reproducible W0-P07 Agent Substrate persistence, snapshot secret-leakage,
# worker-crash, and template-upgrade spike.
# Runs on `kind-substrate` in dedicated namespace/atespace `w0-p07-persistence`.

CTX="${KUBE_CONTEXT:-kind-substrate}"
NS="w0-p07-persistence"
ATESPACE="w0-p07-persistence"
KUBECTL_ATE="${KUBECTL_ATE:-/tmp/kubectl-ate}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPENCLAW_IMAGE="ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1"
LOCAL_PROXY_PORT="${LOCAL_PROXY_PORT:-18799}"

if ! command -v "${KUBECTL_ATE}" >/dev/null 2>&1; then
  echo "error: ${KUBECTL_ATE} not found" >&2
  exit 1
fi

TMP_TPL_DIR="$(mktemp -d "${TMPDIR:-/tmp}/w0p07-tpls.XXXXXX")"
PROXY_PID=""

stop_proxy() {
  if [[ -n "${PROXY_PID:-}" ]]; then
    kill "${PROXY_PID}" 2>/dev/null || true
    wait "${PROXY_PID}" 2>/dev/null || true
    PROXY_PID=""
  fi
}

cleanup() {
  stop_proxy
  for actor in canary-mem-actor canary-rootfs-actor mediated-mem-actor crash-actor upgrade-actor; do
    "${KUBECTL_ATE}" --context "${CTX}" delete actor "${actor}" -a "${ATESPACE}" >/dev/null 2>&1 || true
  done
  for tpl in canary-memory canary-rootfs mediated-memory openclaw-v1 openclaw-v2; do
    "${KUBECTL_ATE}" --context "${CTX}" delete actor-template "${tpl}" -a "${ATESPACE}" >/dev/null 2>&1 || true
  done
  rm -rf "${TMP_TPL_DIR}"
}
trap cleanup EXIT

log() {
  printf '\n==> %s\n' "$1"
}

wait_golden() {
  local tpl="$1"
  for i in $(seq 1 40); do
    if "${KUBECTL_ATE}" --context "${CTX}" get actor-template "${tpl}" -a "${ATESPACE}" -o yaml 2>/dev/null | grep -q "goldenTag:"; then
      echo "Golden snapshot ready for ${tpl} (poll ${i})"
      return 0
    fi
    sleep 3
  done
  echo "ERROR: golden snapshot timed out for ${tpl}" >&2
  "${KUBECTL_ATE}" --context "${CTX}" get actor-template "${tpl}" -a "${ATESPACE}" -o yaml || true
  return 1
}

start_proxy() {
  local actor="$1"
  stop_proxy
  "${KUBECTL_ATE}" --context "${CTX}" proxy actor "${actor}" -a "${ATESPACE}" "${LOCAL_PROXY_PORT}:18789" >/tmp/w0p07-proxy.log 2>&1 &
  PROXY_PID=$!
  for _ in $(seq 1 40); do
    if curl -sf "http://127.0.0.1:${LOCAL_PROXY_PORT}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  echo "ERROR: proxy for ${actor} failed to become ready" >&2
  cat /tmp/w0p07-proxy.log >&2 || true
  return 1
}

log "0. Apply WorkerPool and create Atespace (${ATESPACE})"
kubectl --context "${CTX}" apply -f "${SCRIPT_DIR}/workerpool.yaml"
kubectl --context "${CTX}" -n "${NS}" rollout status deploy/w0p07-pool --timeout=180s
"${KUBECTL_ATE}" --context "${CTX}" create atespace "${ATESPACE}" 2>/dev/null || true

log "1. Generate per-template YAML manifests"
python3 - "${SCRIPT_DIR}/actor-templates.yaml" "${TMP_TPL_DIR}" <<'PY'
import sys, pathlib
src = pathlib.Path(sys.argv[1]).read_text()
out_dir = pathlib.Path(sys.argv[2])
docs = [d.strip() for d in src.split("\n---") if d.strip()]
for i, doc in enumerate(docs):
    name = None
    for line in doc.splitlines():
        if line.strip().startswith("name:"):
            name = line.split(":", 1)[1].strip()
            break
    (out_dir / f"{i:02d}-{name}.yaml").write_text(doc + "\n")
PY
ls -1 "${TMP_TPL_DIR}"

for f in "${TMP_TPL_DIR}"/*.yaml; do
  tpl_name="$(basename "${f}" .yaml | sed 's/^[0-9][0-9]-//')"
  "${KUBECTL_ATE}" --context "${CTX}" create actor-template -f "${f}" 2>/dev/null || true
  wait_golden "${tpl_name}"
done

log "2. Test (a): Secret leakage into snapshots (MEMORY vs ROOTFS vs Mediated)"
for pair in "canary-mem-actor:canary-memory" "canary-rootfs-actor:canary-rootfs" "mediated-mem-actor:mediated-memory"; do
  actor="${pair%%:*}"
  tpl="${pair##*:}"
  "${KUBECTL_ATE}" --context "${CTX}" delete actor "${actor}" -a "${ATESPACE}" >/dev/null 2>&1 || true
  "${KUBECTL_ATE}" --context "${CTX}" create actor "${actor}" -a "${ATESPACE}" --template "${tpl}"
  "${KUBECTL_ATE}" --context "${CTX}" resume actor "${actor}" -a "${ATESPACE}"
  start_proxy "${actor}"
  curl -sf "http://127.0.0.1:${LOCAL_PROXY_PORT}/healthz"
  echo ""
  stop_proxy
  "${KUBECTL_ATE}" --context "${CTX}" suspend actor "${actor}" -a "${ATESPACE}" --mode=sync
  actor_uid="$("${KUBECTL_ATE}" --context "${CTX}" get actor "${actor}" -a "${ATESPACE}" -o json | python3 -c 'import sys,json; print(json.load(sys.stdin)["metadata"]["uid"])')"
  echo "--- Inspecting rustfs snapshot artifacts for ${actor} (uid=${actor_uid}) ---"
  kubectl --context "${CTX}" -n ate-system exec deploy/rustfs -- sh -c "
    snap_dir=\"/data/ate-snapshots/atespaces/${ATESPACE}/actors/${actor_uid}/snapshots\"
    ls -lhR \"\${snap_dir}\"
    echo 'ENV_CANARY_MATCHES:' \$(grep -ra 'KUBECLAW_CANARY_ENV_SECRET_9911' \"\${snap_dir}\" 2>/dev/null | wc -l)
    echo 'HEAP_CANARY_MATCHES:' \$(grep -ra 'KUBECLAW_CANARY_HEAP_SECRET_9911' \"\${snap_dir}\" 2>/dev/null | wc -l)
    echo 'TMP_CANARY_MATCHES:' \$(grep -ra 'KUBECLAW_CANARY_TMP_SECRET_9911' \"\${snap_dir}\" 2>/dev/null | wc -l)
    echo 'STATE_CANARY_MATCHES:' \$(grep -ra 'KUBECLAW_CANARY_STATE_9911' \"\${snap_dir}\" 2>/dev/null | wc -l)
    grep -rn 'KUBECLAW_CANARY_' \"\${snap_dir}\" 2>/dev/null | cut -d: -f1 | sort -u || true
  "
done

log "3. Test (b): Worker pod crash / interruption & restore semantics"
"${KUBECTL_ATE}" --context "${CTX}" delete actor crash-actor -a "${ATESPACE}" >/dev/null 2>&1 || true
"${KUBECTL_ATE}" --context "${CTX}" create actor crash-actor -a "${ATESPACE}" --template openclaw-v1
"${KUBECTL_ATE}" --context "${CTX}" resume actor crash-actor -a "${ATESPACE}"
start_proxy crash-actor
curl -sf "http://127.0.0.1:${LOCAL_PROXY_PORT}/write?msg=checkpoint-v1"
echo ""
stop_proxy
"${KUBECTL_ATE}" --context "${CTX}" suspend actor crash-actor -a "${ATESPACE}" --mode=sync

# Resume, write uncheckpointed data, then abruptly kill the worker pod
"${KUBECTL_ATE}" --context "${CTX}" resume actor crash-actor -a "${ATESPACE}"
start_proxy crash-actor
curl -sf "http://127.0.0.1:${LOCAL_PROXY_PORT}/write?msg=uncheckpointed-post-sync-LOST"
echo ""
curl -sf "http://127.0.0.1:${LOCAL_PROXY_PORT}/read"
echo ""
stop_proxy

worker_pod="$("${KUBECTL_ATE}" --context "${CTX}" get actor crash-actor -a "${ATESPACE}" -o json | python3 -c 'import sys,json; print(json.load(sys.stdin)["status"]["workerAssignment"]["worker"]["name"])')"
echo "Deleting assigned worker pod: ${worker_pod}"
kubectl --context "${CTX}" -n "${NS}" delete pod "${worker_pod}" --grace-period=0 --force
sleep 3
kubectl --context "${CTX}" -n "${NS}" rollout status deploy/w0p07-pool --timeout=120s
"${KUBECTL_ATE}" --context "${CTX}" get actor crash-actor -a "${ATESPACE}" -o yaml | grep -E "state:|crash|message" || true
"${KUBECTL_ATE}" --context "${CTX}" revert actor crash-actor -a "${ATESPACE}"
"${KUBECTL_ATE}" --context "${CTX}" resume actor crash-actor -a "${ATESPACE}"
start_proxy crash-actor
echo "After crash + revert + resume:"
curl -sf "http://127.0.0.1:${LOCAL_PROXY_PORT}/read"
echo ""
stop_proxy

log "4. Test (c): Template upgrade (openclaw-v1 -> openclaw-v2) while SUSPENDED"
"${KUBECTL_ATE}" --context "${CTX}" delete actor upgrade-actor -a "${ATESPACE}" >/dev/null 2>&1 || true
"${KUBECTL_ATE}" --context "${CTX}" create actor upgrade-actor -a "${ATESPACE}" --template openclaw-v1
"${KUBECTL_ATE}" --context "${CTX}" resume actor upgrade-actor -a "${ATESPACE}"
start_proxy upgrade-actor
curl -sf "http://127.0.0.1:${LOCAL_PROXY_PORT}/write?msg=durable-across-template-upgrade"
echo ""
curl -sf "http://127.0.0.1:${LOCAL_PROXY_PORT}/read"
echo ""
stop_proxy
"${KUBECTL_ATE}" --context "${CTX}" suspend actor upgrade-actor -a "${ATESPACE}" --mode=sync
"${KUBECTL_ATE}" --context "${CTX}" update actor upgrade-actor -a "${ATESPACE}" --template openclaw-v2
"${KUBECTL_ATE}" --context "${CTX}" resume actor upgrade-actor -a "${ATESPACE}"
start_proxy upgrade-actor
echo "After template upgrade v1 -> v2 + resume:"
curl -sf "http://127.0.0.1:${LOCAL_PROXY_PORT}/read"
echo ""
stop_proxy

log "5. Spike completed cleanly"
