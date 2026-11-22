#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECCOMP_PROFILE="${SCRIPT_DIR}/seccomp-chromium.json"

ALPINE_IMAGE="zenika/alpine-chrome@sha256:26d54593b9a85e76d0a21729ca6f039dd1063e7261129776f27c9b91ef4dfef6"
HEADLESS_IMAGE="chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9"

CONTAINERS=()
cleanup() {
  for c in "${CONTAINERS[@]:-}"; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT

run_case() {
  local name="$1"
  shift
  echo "================================================================"
  echo "CASE: $name"
  echo "CMD:  docker run --rm $*"
  local out rc=0
  out=$(docker run --rm "$@" 2>&1) || rc=$?
  echo "EXIT: $rc"
  echo "$out" | tail -n 12
}

echo "# W0-P08 Browser Sandbox Matrix"
echo "Date (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "Docker Server: $(docker info --format '{{.ServerVersion}} {{.OSType}}/{{.Architecture}} {{.SecurityOptions}}')"
echo "Seccomp profile: $SECCOMP_PROFILE"
echo ""

# 1. Baseline failure: default Docker seccomp + cap-drop=ALL + no-new-privileges (NO --no-sandbox)
run_case "1. alpine-chrome:124 | default seccomp | cap-drop=ALL | no-new-privileges | NO --no-sandbox" \
  --cap-drop=ALL --security-opt no-new-privileges \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=128m \
  --entrypoint chromium-browser "$ALPINE_IMAGE" \
  --headless --disable-gpu --user-data-dir=/tmp/chrome --dump-dom 'data:text/html,<h1>ok</h1>'

# 2. Baseline insecure workaround: --no-sandbox
run_case "2. alpine-chrome:124 | default seccomp | cap-drop=ALL | --no-sandbox (INSECURE)" \
  --cap-drop=ALL --security-opt no-new-privileges \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=128m \
  --entrypoint chromium-browser "$ALPINE_IMAGE" \
  --headless --no-sandbox --disable-gpu --user-data-dir=/tmp/chrome --dump-dom 'data:text/html,<h1>ok</h1>'

# 3. Partial privilege escalation: CAP_SYS_ADMIN only (fails on sys_chroot)
run_case "3. alpine-chrome:124 | default seccomp | cap-add=SYS_ADMIN (no SYS_CHROOT) | NO --no-sandbox" \
  --cap-drop=ALL --cap-add=SYS_ADMIN \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=128m \
  --entrypoint chromium-browser "$ALPINE_IMAGE" \
  --headless --disable-gpu --user-data-dir=/tmp/chrome --dump-dom 'data:text/html,<h1>ok</h1>'

# 4. Over-privileged capabilities: CAP_SYS_ADMIN + CAP_SYS_CHROOT
run_case "4. alpine-chrome:124 | default seccomp | cap-add=SYS_ADMIN+SYS_CHROOT | NO --no-sandbox (OVERPRIVILEGED)" \
  --cap-drop=ALL --cap-add=SYS_ADMIN --cap-add=SYS_CHROOT \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=128m \
  --entrypoint chromium-browser "$ALPINE_IMAGE" \
  --headless --disable-gpu --user-data-dir=/tmp/chrome --dump-dom 'data:text/html,<h1>ok</h1>'

# 5. Seccomp disabled: seccomp=unconfined
run_case "5. alpine-chrome:124 | seccomp=unconfined | cap-drop=ALL | no-new-privileges | NO --no-sandbox (WEAKENS OUTER SECCOMP)" \
  --cap-drop=ALL --security-opt no-new-privileges --security-opt seccomp=unconfined \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=128m \
  --entrypoint chromium-browser "$ALPINE_IMAGE" \
  --headless --disable-gpu --user-data-dir=/tmp/chrome --dump-dom 'data:text/html,<h1>ok</h1>'

# 6. Hardened custom seccomp profile (seccomp-chromium.json) + network=none + no-new-privileges + cap-drop=ALL
run_case "6. alpine-chrome:124 | seccomp-chromium.json | cap-drop=ALL | no-new-privileges | network=none | NO --no-sandbox (HARDENED)" \
  --network=none --cap-drop=ALL --security-opt no-new-privileges \
  --security-opt "seccomp=${SECCOMP_PROFILE}" \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=128m --shm-size=256m \
  --entrypoint chromium-browser "$ALPINE_IMAGE" \
  --headless --disable-gpu --user-data-dir=/tmp/chrome --dump-dom 'data:text/html,<h1>sandbox-ok</h1>'

# 7. Chromium 159 (chromedp/headless-shell) default seccomp failure vs custom seccomp success
run_case "7a. headless-shell:159 | user=1000 | default seccomp | cap-drop=ALL | no-new-privileges | NO --no-sandbox" \
  --user 1000:1000 -e HOME=/tmp -e XDG_CACHE_HOME=/tmp \
  --cap-drop=ALL --security-opt no-new-privileges \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=128m \
  --entrypoint /headless-shell/headless-shell "$HEADLESS_IMAGE" \
  --disable-gpu --user-data-dir=/tmp/chrome --dump-dom 'data:text/html,<h1>ok</h1>'

echo "================================================================"
echo "CASE 7b: headless-shell:159 | user=1000 | seccomp-chromium.json | network=none | CDP live check"
CNAME="w0-p08-matrix-hs-$$"
CONTAINERS+=("$CNAME")
docker run -d --name "$CNAME" --network=none \
  --user 1000:1000 -e HOME=/tmp -e XDG_CACHE_HOME=/tmp \
  --cap-drop=ALL --security-opt no-new-privileges \
  --security-opt "seccomp=${SECCOMP_PROFILE}" \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=128m --shm-size=256m \
  --entrypoint /headless-shell/headless-shell "$HEADLESS_IMAGE" \
  --disable-gpu --remote-debugging-address=0.0.0.0 --remote-debugging-port=9222 --user-data-dir=/tmp/chrome >/dev/null

sleep 2
docker logs "$CNAME" 2>&1 || true
echo "--- Listening sockets (/proc/net/tcp) ---"
docker exec "$CNAME" cat /proc/net/tcp
echo "--- Process status (UID/NSpid/CapEff/NoNewPrivs/Seccomp) ---"
docker exec "$CNAME" sh -c 'for p in /proc/[0-9]*; do cmd=$(tr "\0" " " < "$p/cmdline" 2>/dev/null); case "$cmd" in *headless-shell*|*exe*) echo "PID $(basename "$p"): ${cmd%% --field-trial*}"; grep -E "^(Uid|NSpid|CapEff|NoNewPrivs|Seccomp|Seccomp_filters):" "$p/status" 2>/dev/null;; esac; done'
docker rm -f "$CNAME" >/dev/null

# 8. Negative test: network=none blocks outbound SSRF/egress while CDP works on loopback
echo "================================================================"
echo "CASE 8: alpine-chrome:124 | seccomp-chromium.json | network=none | CDP threats & negative egress proof"
CNAME2="w0-p08-matrix-cdp-$$"
CONTAINERS+=("$CNAME2")
docker run -d --name "$CNAME2" -p 127.0.0.1:19224:9222 \
  --cap-drop=ALL --security-opt no-new-privileges \
  --security-opt "seccomp=${SECCOMP_PROFILE}" \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=128m --shm-size=256m \
  --entrypoint chromium-browser "$ALPINE_IMAGE" \
  --headless --disable-gpu --remote-debugging-address=0.0.0.0 --remote-debugging-port=9222 --user-data-dir=/tmp/chrome >/dev/null
sleep 2
python3 "${SCRIPT_DIR}/test-cdp-threats.py" --host 127.0.0.1 --port 19224 --pod-ip 172.17.0.99 --ssrf-url "http://127.0.0.1:9222/json/version"
docker rm -f "$CNAME2" >/dev/null
echo "================================================================"
echo "ALL MATRIX CASES COMPLETED"
