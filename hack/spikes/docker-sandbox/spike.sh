#!/usr/bin/env bash
set -euo pipefail

# Reproducible W0-P02 spike: OpenClaw running inside a Docker Sandbox (sbx) microVM.
# Does not mutate global sbx policies; cleans up all temporary sandboxes and directories on exit.

OPENCLAW_IMAGE="${OPENCLAW_IMAGE:-ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1}"
SANDBOX_NAME="${SANDBOX_NAME:-kubeclaw-w0p02-spike}"
SANDBOX_STATE_NAME="${SANDBOX_STATE_NAME:-kubeclaw-w0p02-state-spike}"
HOST_PORT="${HOST_PORT:-18789}"
KEEP_SANDBOX="${KEEP_SANDBOX:-0}"

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/kubeclaw-w0p02.XXXXXX")"
WS_DIR="${TMP_ROOT}/workspace"
STATE_DIR="${TMP_ROOT}/openclaw-state"
HOST_SENTINEL="${TMP_ROOT}/host-only-secret.txt"

cleanup() {
  if [ "${KEEP_SANDBOX}" = "1" ]; then
    echo "KEEP_SANDBOX=1 set; leaving ${SANDBOX_NAME} and ${TMP_ROOT}"
    return 0
  fi
  sbx rm --force "${SANDBOX_NAME}" >/dev/null 2>&1 || true
  sbx rm --force "${SANDBOX_STATE_NAME}" >/dev/null 2>&1 || true
  rm -rf "${TMP_ROOT}"
}
trap cleanup EXIT

log() {
  printf '\n==> %s\n' "$1"
}

log "0. Preflight: sbx version & policy (must stay default-deny)"
sbx --version
sbx policy ls

log "1. Prepare temporary workspace git repo, state dir, and host-only sentinel"
mkdir -p "${WS_DIR}" "${STATE_DIR}"
printf 'host-only-sentinel\n' > "${HOST_SENTINEL}"
git -C "${WS_DIR}" init -b main
git -C "${WS_DIR}" config user.name "KubeClaw Spike"
git -C "${WS_DIR}" config user.email "spike@kubeclaw.local"
printf 'hello from host\n' > "${WS_DIR}/README.md"
git -C "${WS_DIR}" add README.md
git -C "${WS_DIR}" commit -m "host init"

log "2. Create OpenClaw sandbox via sbx (shell kit + pinned OpenClaw image)"
sbx create --no-input \
  --name "${SANDBOX_NAME}" \
  -t "${OPENCLAW_IMAGE}" \
  shell "${WS_DIR}"

sbx ls
sbx inspect "${SANDBOX_NAME}"

log "3. Shell execution, runtime identity, and host filesystem isolation inside microVM"
sbx exec "${SANDBOX_NAME}" sh -c '
  id
  uname -a
  node --version
  node /app/dist/index.js --version
  git --version
'
if sbx exec "${SANDBOX_NAME}" sh -c "test -e '${HOST_SENTINEL}' || test -d /Users" 2>/dev/null; then
  echo "ERROR: host path leaked into microVM" >&2
  exit 1
fi
echo "OK: host sentinel (${HOST_SENTINEL}) and /Users are unreachable inside microVM"

log "4. Start OpenClaw Gateway inside microVM and verify health + published port"
EPHEMERAL_TOKEN="w0p02-ephemeral-$(date +%s)"
# shellcheck disable=SC2016
sbx exec -e "OPENCLAW_GATEWAY_TOKEN=${EPHEMERAL_TOKEN}" "${SANDBOX_NAME}" sh -c '
  mkdir -p /home/node/.openclaw
  cat > /home/node/.openclaw/openclaw.json <<EOF
{
  "gateway": {
    "mode": "local",
    "bind": "lan",
    "port": 18789,
    "auth": {
      "mode": "token"
    }
  }
}
EOF
  nohup node /app/dist/index.js gateway > /tmp/openclaw-gateway.log 2>&1 &
  for i in $(seq 1 20); do
    if node -e "const net=require(\"net\");const s=net.connect(18789,\"127.0.0.1\",()=>{s.end();process.exit(0)});s.on(\"error\",()=>process.exit(1));" 2>/dev/null; then
      echo "OpenClaw Gateway TCP 18789 ready after ${i}s"
      break
    fi
    sleep 1
  done
  node /app/dist/index.js health
'

sbx port publish "${SANDBOX_NAME}" "${HOST_PORT}:18789"
sbx port ls "${SANDBOX_NAME}"
HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${HOST_PORT}/")"
echo "Host HTTP GET http://127.0.0.1:${HOST_PORT}/ -> ${HTTP_CODE}"
test "${HTTP_CODE}" = "200"

log "5. Verify Locked Down default-deny egress inside microVM"
EGRESS_OUT="$(sbx exec "${SANDBOX_NAME}" sh -c 'curl -sS -i --max-time 5 https://example.com 2>&1 || true')"
printf '%s\n' "${EGRESS_OUT}"
printf '%s\n' "${EGRESS_OUT}" | grep -q "403 Forbidden"

log "6. Git operation inside microVM and host verification"
sbx exec "${SANDBOX_NAME}" sh -c "
  cd '${WS_DIR}'
  printf 'written from microVM\n' > vm-file.txt
  git add vm-file.txt
  git commit -m 'commit from microVM'
"
git -C "${WS_DIR}" log --oneline -n 2

log "7. State persistence across sbx stop -> start"
sbx exec "${SANDBOX_NAME}" sh -c "
  printf 'ws-marker\n' > '${WS_DIR}/persist-ws.txt'
  printf 'openclaw-state-marker\n' > /home/node/.openclaw/persist-state.txt
  printf 'home-marker\n' > /home/node/persist-home.txt
  printf 'tmp-marker\n' > /tmp/persist-tmp.txt
"
sbx stop "${SANDBOX_NAME}"
sbx ls
sbx exec "${SANDBOX_NAME}" sh -c "
  ps -ef
  cat '${WS_DIR}/persist-ws.txt'
  cat /home/node/.openclaw/persist-state.txt
  cat /home/node/persist-home.txt
  cat /tmp/persist-tmp.txt
"
sbx port ls "${SANDBOX_NAME}"

log "8. Deletion semantics (sbx rm --force): sandbox overlay gone, host workspace preserved"
sbx rm --force "${SANDBOX_NAME}"
sbx create --no-input \
  --name "${SANDBOX_NAME}" \
  -t "${OPENCLAW_IMAGE}" \
  shell "${WS_DIR}"
sbx exec "${SANDBOX_NAME}" sh -c "
  test ! -e /home/node/.openclaw/persist-state.txt
  test ! -e /home/node/persist-home.txt
  test ! -e /tmp/persist-tmp.txt
  cat '${WS_DIR}/persist-ws.txt'
"
echo "OK: /home/node/.openclaw, /home/node, and /tmp reset on sbx rm; host workspace preserved"
sbx rm --force "${SANDBOX_NAME}"

log "9. Explicit OpenClaw state mount (STATE_DIR:/home/node/.openclaw) survives sbx rm"
sbx create --no-input \
  --name "${SANDBOX_STATE_NAME}" \
  -t "${OPENCLAW_IMAGE}" \
  shell "${WS_DIR}" "${STATE_DIR}:/home/node/.openclaw"
sbx exec "${SANDBOX_STATE_NAME}" sh -c '
  mount | grep openclaw
  printf "durable-state\n" > /home/node/.openclaw/state-check.txt
'
sbx rm --force "${SANDBOX_STATE_NAME}"
cat "${STATE_DIR}/state-check.txt"
echo "OK: explicit host state mount persisted across sbx rm"

log "10. Verify global policy unchanged"
sbx policy ls
sbx ls
