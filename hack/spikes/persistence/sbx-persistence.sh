#!/usr/bin/env bash
set -euo pipefail

# Reproducible W0-P07 Docker Sandbox (sbx) persistence, crash, and virtiofs atomic-write spike.
# Does not mutate global sbx policies; cleans up temporary sandboxes and directories on exit.

OPENCLAW_IMAGE="${OPENCLAW_IMAGE:-ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1}"
SANDBOX_NAME="${SANDBOX_NAME:-kubeclaw-w0p07-sbx}"
KEEP_SANDBOX="${KEEP_SANDBOX:-0}"

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/kubeclaw-w0p07-sbx.XXXXXX")"
WS_DIR="${TMP_ROOT}/workspace"
STATE_DIR="${TMP_ROOT}/openclaw-state"

cleanup() {
  if [[ "${KEEP_SANDBOX}" == "1" ]]; then
    echo "KEEP_SANDBOX=1 set; leaving ${SANDBOX_NAME} and ${TMP_ROOT}"
    return 0
  fi
  sbx rm --force "${SANDBOX_NAME}" >/dev/null 2>&1 || true
  rm -rf "${TMP_ROOT}"
}
trap cleanup EXIT

log() {
  printf '\n==> %s\n' "$1"
}

log "0. Preflight: sbx version & clean baseline"
sbx --version
sbx policy ls

mkdir -p "${WS_DIR}" "${STATE_DIR}"
printf '# Initial Workspace\n' > "${WS_DIR}/README.md"

log "1. Create sandbox with explicit workspace + STATE_DIR:/home/node/.openclaw"
sbx create --no-input \
  --name "${SANDBOX_NAME}" \
  -t "${OPENCLAW_IMAGE}" \
  shell "${WS_DIR}" "${STATE_DIR}:/home/node/.openclaw"

sbx exec "${SANDBOX_NAME}" sh -c '
  mount | grep -E "openclaw|workspace" || true
  id
'

log "2. Seed Tier 1 (workspace), Tier 2 (OpenClaw state), and Tier 3/rootfs ephemeral files"
EPHEMERAL_TOKEN="w0p07-ephemeral-gw-token"
# shellcheck disable=SC2016
sbx exec -e "OPENCLAW_GATEWAY_TOKEN=${EPHEMERAL_TOKEN}" "${SANDBOX_NAME}" sh -c '
  set -e
  mkdir -p /home/node/.openclaw/agents/main/sessions
  cat > /home/node/.openclaw/openclaw.json <<EOF
{
  "gateway": {
    "mode": "local",
    "bind": "lan",
    "port": 18789,
    "auth": { "mode": "token" }
  }
}
EOF
  printf "# Memory Tier 2\nfact=durable-openclaw-state\n" > /home/node/.openclaw/MEMORY.md
  printf "{\"sessions\":[{\"id\":\"s1\",\"status\":\"active\"}]}\n" > /home/node/.openclaw/agents/main/sessions/sessions.json
  printf "workspace-durable-v1\n" > "'"${WS_DIR}"'/project.txt"
  printf "ephemeral-tmp-marker\n" > /tmp/ephemeral-tmp.txt
  printf "ephemeral-home-marker\n" > /home/node/ephemeral-home.txt
  printf "ephemeral-vartmp-marker\n" > /var/tmp/ephemeral-vartmp.txt

  nohup node /app/dist/index.js gateway > /tmp/openclaw-gateway.log 2>&1 &
  GW_PID=$!
  echo "${GW_PID}" > /tmp/gw.pid
  for i in $(seq 1 20); do
    if node -e "const net=require(\"net\");const s=net.connect(18789,\"127.0.0.1\",()=>{s.end();process.exit(0)});s.on(\"error\",()=>process.exit(1));" 2>/dev/null; then
      echo "Gateway ready (pid=${GW_PID}) after ${i}s"
      break
    fi
    sleep 1
  done
'

log "3. Abrupt process crash (kill -9 gateway) + sbx stop -> restart"
# shellcheck disable=SC2016
sbx exec "${SANDBOX_NAME}" sh -c '
  kill -9 "$(cat /tmp/gw.pid)" 2>/dev/null || true
  sleep 1
'
sbx stop "${SANDBOX_NAME}"
# shellcheck disable=SC2016
# shellcheck disable=SC2016
sbx exec -e "WS_DIR=${WS_DIR}" "${SANDBOX_NAME}" sh -c '
  set -e
  test "$(cat "${WS_DIR}/project.txt")" = "workspace-durable-v1"
  grep -q "fact=durable-openclaw-state" /home/node/.openclaw/MEMORY.md
  test -f /tmp/ephemeral-tmp.txt
  test -f /home/node/ephemeral-home.txt
  echo "OK: Tier 1, Tier 2, and rootfs overlay survived kill -9 + sbx stop"
'

log "4. Test concurrent/atomic write safety on virtiofs (/home/node/.openclaw)"
# Start host-side reader loop checking for partial/corrupted JSON while microVM performs rapid atomic renames
(
  for _ in $(seq 1 200); do
    if [[ -f "${STATE_DIR}/agents/main/sessions/sessions.json" ]]; then
      python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "${STATE_DIR}/agents/main/sessions/sessions.json" || {
        echo "CORRUPT_JSON_READ_ON_HOST" >&2
        exit 1
      }
    fi
    sleep 0.01
  done
) &
HOST_READER_PID=$!

sbx exec "${SANDBOX_NAME}" node -e '
  const fs = require("fs");
  const path = "/home/node/.openclaw/agents/main/sessions/sessions.json";
  for (let i = 1; i <= 100; i++) {
    const tmp = path + ".tmp." + process.pid;
    const payload = JSON.stringify({ seq: i, ts: Date.now(), status: "ok", pad: "x".repeat(512) }) + "\n";
    const fd = fs.openSync(tmp, "w", 0o600);
    fs.writeSync(fd, payload);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fs.renameSync(tmp, path);
  }
  console.log("OK: 100 atomic fsync+rename writes completed inside microVM");
'
wait "${HOST_READER_PID}"
echo "OK: 200 concurrent host JSON reads observed zero torn/partial writes"
cat "${STATE_DIR}/agents/main/sessions/sessions.json"

log "5. Destroy sandbox (sbx rm --force) and recreate fresh sandbox with same durable mounts"
sbx rm --force "${SANDBOX_NAME}"
sbx create --no-input \
  --name "${SANDBOX_NAME}" \
  -t "${OPENCLAW_IMAGE}" \
  shell "${WS_DIR}" "${STATE_DIR}:/home/node/.openclaw"

# shellcheck disable=SC2016
sbx exec -e "WS_DIR=${WS_DIR}" "${SANDBOX_NAME}" sh -c '
  set -e
  test "$(cat "${WS_DIR}/project.txt")" = "workspace-durable-v1"
  grep -q "fact=durable-openclaw-state" /home/node/.openclaw/MEMORY.md
  grep -q "\"seq\":100" /home/node/.openclaw/agents/main/sessions/sessions.json
  test ! -e /tmp/ephemeral-tmp.txt
  test ! -e /home/node/ephemeral-home.txt
  test ! -e /var/tmp/ephemeral-vartmp.txt
  echo "OK: Tier 1 + Tier 2 survived sbx rm --force; ephemeral rootfs/tmp/home wiped"
'

log "6. Verify clean teardown & policy unchanged"
sbx rm --force "${SANDBOX_NAME}"
sbx ls
sbx policy ls
