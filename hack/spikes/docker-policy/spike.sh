#!/usr/bin/env bash
set -euo pipefail

# Reproducible W0-P03 spike: Docker Sandbox (sbx) network policy & credential mediation.
# Uses sandbox-scoped rules/secrets and synthetic dummy tokens only; restores clean Locked Down state on exit.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPENCLAW_IMAGE="${OPENCLAW_IMAGE:-ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1}"
NET_SBX="${NET_SBX:-kubeclaw-w0p03-net}"
CRED_SBX="${CRED_SBX:-kubeclaw-w0p03-cred}"

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/kubeclaw-w0p03.XXXXXX")"
PORT_FILE="${TMP_ROOT}/echo.port"
SRV_PID=""
CUSTOM_PH=""
HTTPS_PH=""
PORT=""
HOST_IP=""
TRACKED_RULES=()

log() {
  printf '\n==> %s\n' "$1"
}

add_allow() {
  local sbx_name="$1"
  shift
  sbx policy allow network --sandbox "${sbx_name}" "$@"
}

add_deny() {
  local sbx_name="$1"
  shift
  sbx policy deny network --sandbox "${sbx_name}" "$@"
}

rm_rule_resource() {
  local sbx_name="$1"
  shift
  sbx policy rm network -f --sandbox "${sbx_name}" "$@" >/dev/null 2>&1 || true
}

cleanup() {
  set +e
  for rule_id in "${TRACKED_RULES[@]:-}"; do
    [ -n "${rule_id}" ] && sbx policy rm network -f --sandbox "${NET_SBX}" --id "${rule_id}" >/dev/null 2>&1 || true
  done
  if [ -n "${CUSTOM_PH}" ]; then
    sbx secret rm -f --sandbox "${CRED_SBX}" --placeholder "${CUSTOM_PH}" >/dev/null 2>&1 || true
  fi
  if [ -n "${HTTPS_PH}" ]; then
    sbx secret rm -f --sandbox "${CRED_SBX}" --placeholder "${HTTPS_PH}" >/dev/null 2>&1 || true
  fi
  sbx secret rm -f --sandbox "${CRED_SBX}" github >/dev/null 2>&1 || true
  sbx secret rm -f --sandbox "${CRED_SBX}" anthropic >/dev/null 2>&1 || true
  sbx rm --force "${NET_SBX}" >/dev/null 2>&1 || true
  sbx rm --force "${CRED_SBX}" >/dev/null 2>&1 || true
  sbx rm --force w0p03-test >/dev/null 2>&1 || true
  if [ -n "${SRV_PID}" ]; then
    kill "${SRV_PID}" >/dev/null 2>&1 || true
  fi
  rm -rf "${TMP_ROOT}"
}
trap cleanup EXIT

# Remove any leftover probe sandboxes or stale scoped test secrets first
sbx rm --force w0p03-test >/dev/null 2>&1 || true
sbx rm --force "${NET_SBX}" >/dev/null 2>&1 || true
sbx rm --force "${CRED_SBX}" >/dev/null 2>&1 || true
for ph in $(sbx secret ls 2>/dev/null | awk -v sbx="${CRED_SBX}" '$1 == sbx {for (i=1; i<=NF; i++) if ($i ~ /^kc-(ph|https)-/) print $i}'); do
  sbx secret rm -f --sandbox "${CRED_SBX}" --placeholder "${ph}" >/dev/null 2>&1 || true
done
sbx secret rm -f --sandbox "${CRED_SBX}" github >/dev/null 2>&1 || true
sbx secret rm -f --sandbox "${CRED_SBX}" anthropic >/dev/null 2>&1 || true

log "0. Preflight: sbx version, global policy (must be Locked Down), secrets, and baseline check"
sbx --version
sbx policy ls --wide
sbx secret ls
sbx policy check network api.github.com || true

log "1. Create sandbox (${NET_SBX}) and verify Locked Down default-deny behavior"
sbx create --no-input --name "${NET_SBX}" -t "${OPENCLAW_IMAGE}" shell

sbx exec "${NET_SBX}" python3 - <<'PY'
import socket, struct, subprocess

def run(cmd):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    print(f"$ {cmd}\nRC={p.returncode}\nSTDOUT={p.stdout.strip()}\nSTDERR={p.stderr.strip()}\n")

run('curl -sS -i --max-time 5 https://api.github.com')
run('curl -sS -i --max-time 5 --noproxy "*" https://api.github.com')
run('curl -sS -i --max-time 5 http://example.com')
run('curl -sS -i --max-time 5 --noproxy "*" http://example.com')
run('curl -sS -i --max-time 5 https://1.1.1.1')
run('curl -sS -i --max-time 5 --noproxy "*" https://1.1.1.1')
run('curl -sS -i --max-time 5 https://dns.google/dns-query?name=example.com')

for h in ['api.github.com', 'example.com']:
    try:
        print(f"DNS getaddrinfo({h}):", socket.getaddrinfo(h, 443, type=socket.SOCK_STREAM))
    except Exception as e:
        print(f"DNS getaddrinfo({h}) ERR:", e)

# Raw UDP 53
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    q = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
    s.sendto(q, ('1.1.1.1', 53))
    data, addr = s.recvfrom(512)
    print("Raw UDP 53 recv:", len(data), addr)
except Exception as e:
    print("Raw UDP 53 ERR:", e)
finally:
    s.close()

# Raw TCP bypasses
dns_q = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
for name, host, port, payload in [
    ('Raw TCP 53 DNS', '1.1.1.1', 53, struct.pack('!H', len(dns_q)) + dns_q),
    ('Raw TCP 80 HTTP', '1.1.1.1', 80, b'GET / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n'),
    ('Raw TCP 443 non-TLS', '1.1.1.1', 443, b'HELLO\r\n'),
    ('Raw TCP 22 SSH', '1.1.1.1', 22, b'SSH-2.0-OpenSSH_9.0\r\n'),
]:
    try:
        sock = socket.create_connection((host, port), timeout=3)
        sock.settimeout(3)
        sock.sendall(payload)
        data = sock.recv(512)
        print(f"{name}: RECV {len(data)} bytes: {data!r}")
        sock.close()
    except Exception as e:
        print(f"{name}: ERR {type(e).__name__}: {e}")
PY

log "2. Exact hostname allow/deny, same-scope conflict refusal, and deny precedence"
add_allow "${NET_SBX}" api.github.com
sbx policy check network --sandbox "${NET_SBX}" -v api.github.com || true
sbx policy check network --sandbox "${NET_SBX}" -v gist.github.com || true
sbx policy deny network --sandbox "${NET_SBX}" api.github.com 2>&1 || true
# shellcheck disable=SC2016
sbx exec "${NET_SBX}" sh -c '
  echo "api.github.com proxy HTTP: $(curl -sS -o /dev/null -w "%{http_code}" --max-time 10 https://api.github.com/zen)"
  echo "api.github.com noproxy HTTP: $(curl -sS -o /dev/null -w "%{http_code}" --max-time 10 --noproxy "*" https://api.github.com/zen)"
'
rm_rule_resource "${NET_SBX}" --resource api.github.com

log "3. Wildcards (* single-label vs ** multi-label + apex) and explicit deny override"
add_allow "${NET_SBX}" '*.github.com'
for h in api.github.com github.com raw.githubusercontent.com a.b.github.com; do
  printf 'check *.github.com vs %s:\n' "$h"
  sbx policy check network --sandbox "${NET_SBX}" "$h" || true
done
add_deny "${NET_SBX}" gist.github.com
sbx policy check network --sandbox "${NET_SBX}" -v gist.github.com || true
sbx exec "${NET_SBX}" sh -c 'curl -sS -i --max-time 5 https://gist.github.com 2>&1 | tail -n 6 || true'
rm_rule_resource "${NET_SBX}" --resource '*.github.com'
rm_rule_resource "${NET_SBX}" --resource gist.github.com

add_allow "${NET_SBX}" '**.github.com'
for h in api.github.com github.com a.b.github.com; do
  printf 'check **.github.com vs %s:\n' "$h"
  sbx policy check network --sandbox "${NET_SBX}" "$h" || true
done
rm_rule_resource "${NET_SBX}" --resource '**.github.com'

log "4. Port restrictions: bare host (all TCP ports) vs explicit :443"
add_allow "${NET_SBX}" example.com
for p in example.com:443 example.com:80 example.com:8443 example.com:22; do
  sbx policy check network --sandbox "${NET_SBX}" "$p" || true
done
rm_rule_resource "${NET_SBX}" --resource example.com

add_allow "${NET_SBX}" example.com:443
for p in example.com:443 example.com:80 example.com:8443; do
  sbx policy check network --sandbox "${NET_SBX}" "$p" || true
done
# shellcheck disable=SC2016
sbx exec "${NET_SBX}" sh -c '
  echo "example.com:443 proxy: $(curl -sS -o /dev/null -w "%{http_code}" --max-time 5 https://example.com)"
  curl -sS -i --max-time 5 http://example.com 2>&1 | tail -n 6 || true
'
rm_rule_resource "${NET_SBX}" --resource example.com:443

log "5. HTTP method, path, and query rules (L7 forward proxy vs transparent block)"
add_allow "${NET_SBX}" api.github.com --method GET --path '/zen'
sbx policy check network --sandbox "${NET_SBX}" api.github.com || true
sbx policy check http --sandbox "${NET_SBX}" --method GET https://api.github.com/zen || true
sbx policy check http --sandbox "${NET_SBX}" --method POST https://api.github.com/zen || true
sbx policy check http --sandbox "${NET_SBX}" --method GET https://api.github.com/users/octocat || true
# shellcheck disable=SC2016
sbx exec "${NET_SBX}" sh -c '
  echo "proxy GET /zen: $(curl -sS -o /dev/null -w "%{http_code}" --max-time 8 https://api.github.com/zen)"
  echo "proxy POST /zen:"
  curl -sS -i --max-time 8 -X POST https://api.github.com/zen 2>&1 | tail -n 6 || true
  echo "proxy GET /users/octocat:"
  curl -sS -i --max-time 8 https://api.github.com/users/octocat 2>&1 | tail -n 6 || true
  echo "noproxy GET /zen:"
  curl -sS -i --max-time 8 --noproxy "*" https://api.github.com/zen 2>&1 || true
'
rm_rule_resource "${NET_SBX}" --resource api.github.com --method GET --path '/zen'

add_allow "${NET_SBX}" api.github.com --method GET --path '/search/*' --query 'q=kubeclaw'
sbx policy check http --sandbox "${NET_SBX}" --method GET 'https://api.github.com/search/repositories?q=kubeclaw' || true
sbx policy check http --sandbox "${NET_SBX}" --method GET 'https://api.github.com/search/repositories?q=other' || true
rm_rule_resource "${NET_SBX}" --resource api.github.com --method GET --path '/search/*' --query 'q=kubeclaw'

log "6. Direct IP allow, resolved-IP CIDR deny interaction, and UDP rule check"
add_allow "${NET_SBX}" 1.1.1.1:443
# shellcheck disable=SC2016
sbx exec "${NET_SBX}" sh -c '
  echo "1.1.1.1:443 proxy: $(curl -sS -o /dev/null -w "%{http_code}" --max-time 5 https://1.1.1.1/)"
  echo "1.1.1.1:443 noproxy: $(curl -sS -o /dev/null -w "%{http_code}" --max-time 5 --noproxy "*" https://1.1.1.1/)"
'
rm_rule_resource "${NET_SBX}" --resource 1.1.1.1:443

add_allow "${NET_SBX}" example.com:443
RESOLVED_IPS="$(sbx exec "${NET_SBX}" python3 -c 'import socket; print(" ".join(sorted(set(ai[4][0] for ai in socket.getaddrinfo("example.com", 443)))))' | tr -d '\r')"
echo "Sandbox resolved example.com -> ${RESOLVED_IPS}"
for ip in ${RESOLVED_IPS}; do
  case "$ip" in
    *:*) cidr="${ip}/128" ;;
    *)   cidr="${ip}/32" ;;
  esac
  add_deny "${NET_SBX}" "${cidr}"
done
sbx policy check network --sandbox "${NET_SBX}" example.com:443 || true
sbx exec "${NET_SBX}" sh -c '
  echo "--- via HTTPS_PROXY with resolved IPs denied ---"
  curl -sS -i --max-time 5 https://example.com 2>&1 || true
  echo "--- via --noproxy * with resolved IPs denied ---"
  curl -sS -i --max-time 5 --noproxy "*" https://example.com 2>&1 || true
'
rm_rule_resource "${NET_SBX}" --resource example.com:443
for ip in ${RESOLVED_IPS}; do
  case "$ip" in
    *:*) cidr="${ip}/128" ;;
    *)   cidr="${ip}/32" ;;
  esac
  rm_rule_resource "${NET_SBX}" --resource "${cidr}"
done

UDP_ADD_OUT="$(add_allow "${NET_SBX}" --protocol udp 1.1.1.1:53 2>&1)"
echo "${UDP_ADD_OUT}"
UDP_RULE_ID="$(printf '%s\n' "${UDP_ADD_OUT}" | grep -Eo '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -n1 || true)"
[ -n "${UDP_RULE_ID}" ] && TRACKED_RULES+=("${UDP_RULE_ID}")
sbx policy check network --sandbox "${NET_SBX}" --protocol udp 1.1.1.1:53 || true
if [ -n "${UDP_RULE_ID}" ]; then
  sbx policy rm network -f --sandbox "${NET_SBX}" --id "${UDP_RULE_ID}"
fi

log "7. Shared-IP, non-decrypted TLS SNI vs Host, MITM TLS, HTTP keep-alive, and unnamed-host edge cases"
add_allow "${NET_SBX}" example.com:443
sbx exec "${NET_SBX}" sh -c '
  echo "--- TLS cert without HTTP rule (forward-bypass, no MITM) ---"
  echo | openssl s_client -proxy gateway.docker.internal:3128 -connect example.com:443 -servername example.com 2>/dev/null | grep -E "subject=|issuer=" || true
'
sbx exec "${NET_SBX}" python3 - <<'PY'
import socket, ssl
ip = socket.gethostbyname('example.com')
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

# Non-decrypted TLS SNI=example.com, inner Host=denied.invalid
p = socket.create_connection(('gateway.docker.internal', 3128), timeout=5)
p.sendall(b'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n')
print("CONNECT:", p.recv(4096).split(b'\r\n', 1)[0])
sp = ctx.wrap_socket(p, server_hostname='example.com')
sp.sendall(b'HEAD / HTTP/1.1\r\nHost: denied.invalid\r\nConnection: close\r\n\r\n')
print("Non-decrypted TLS (SNI=example.com, Host=denied.invalid):", sp.recv(4096).split(b'\r\n', 1)[0])
sp.close()

# Unnamed-host direct TLS to resolved IP with NO SNI while one.one.one.one is denied
try:
    s = socket.create_connection((ip, 443), timeout=5)
    ss = ctx.wrap_socket(s) # No SNI
    ss.sendall(b'HEAD / HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n')
    print("Unnamed-host direct TLS:", ss.recv(4096).split(b'\r\n', 1)[0])
    ss.close()
except Exception as e:
    print("Unnamed-host direct TLS reached origin (no SNI):", type(e).__name__, e)
PY
rm_rule_resource "${NET_SBX}" --resource example.com:443

add_allow "${NET_SBX}" example.com --method GET --path '/**'
sbx exec "${NET_SBX}" sh -c '
  echo "--- TLS cert WITH HTTP rule (MITM by Docker Sandboxes Proxy CA) ---"
  echo | openssl s_client -proxy gateway.docker.internal:3128 -connect example.com:443 -servername example.com 2>/dev/null | grep -E "subject=|issuer=" || true
'
sbx exec "${NET_SBX}" python3 - <<'PY'
import socket, ssl
ctx = ssl.create_default_context()
ctx.load_verify_locations('/etc/ssl/certs/ca-certificates.crt')
p = socket.create_connection(('gateway.docker.internal', 3128), timeout=5)
p.sendall(b'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n')
p.recv(4096)
sp = ctx.wrap_socket(p, server_hostname='example.com')
sp.sendall(b'HEAD / HTTP/1.1\r\nHost: denied.invalid\r\nConnection: close\r\n\r\n')
print("MITM TLS (SNI=example.com, inner Host=denied.invalid):", sp.recv(4096).split(b'\r\n', 1)[0])
sp.close()
PY
rm_rule_resource "${NET_SBX}" --resource example.com --method GET --path '/**'

add_allow "${NET_SBX}" example.com:80
sbx exec "${NET_SBX}" python3 - <<'PY'
import socket
ip = socket.gethostbyname('example.com')

# 1. Transparent port 80 keep-alive
s = socket.create_connection((ip, 80), timeout=5)
s.sendall(b'HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n')
r1 = s.recv(4096).split(b'\r\n', 1)[0]
s.sendall(b'HEAD / HTTP/1.1\r\nHost: denied.invalid\r\nConnection: close\r\n\r\n')
r2 = s.recv(4096).split(b'\r\n', 1)[0]
print("Transparent port 80 keep-alive:", r1, "->", r2)
s.close()

# 2. CONNECT :80 tunnel keep-alive
s = socket.create_connection(('gateway.docker.internal', 3128), timeout=5)
s.sendall(b'CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\n\r\n')
s.recv(4096)
s.sendall(b'HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n')
r1 = s.recv(4096).split(b'\r\n', 1)[0]
s.sendall(b'HEAD / HTTP/1.1\r\nHost: denied.invalid\r\nConnection: close\r\n\r\n')
r2 = s.recv(4096).split(b'\r\n', 1)[0]
print("CONNECT :80 keep-alive:", r1, "->", r2)
s.close()

# 3. Direct HTTP_PROXY keep-alive
s = socket.create_connection(('gateway.docker.internal', 3128), timeout=5)
s.sendall(b'HEAD http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n')
r1 = s.recv(4096).split(b'\r\n', 1)[0]
s.sendall(b'HEAD http://denied.invalid/ HTTP/1.1\r\nHost: denied.invalid\r\nConnection: close\r\n\r\n')
r2 = s.recv(4096).split(b'\r\n', 1)[0]
print("HTTP_PROXY keep-alive:", r1, "->", r2)
s.close()
PY
rm_rule_resource "${NET_SBX}" --resource example.com:80

log "8. Host-side credential mediation (custom secret + built-in service secrets)"
HOST_IP="$(ipconfig getifaddr en0 || ipconfig getifaddr en1 || echo 127.0.0.1)"
python3 "${SCRIPT_DIR}/echo-server.py" "${PORT_FILE}" &
SRV_PID=$!
for _ in $(seq 1 30); do
  [ -s "${PORT_FILE}" ] && break
  sleep 0.1
done
PORT="$(cat "${PORT_FILE}")"
echo "Mock HTTP echo server listening on 0.0.0.0:${PORT} (HOST_IP=${HOST_IP})"

DUMMY_HTTP_SECRET="kc-synthetic-http-secret-00001"
DUMMY_HTTPS_SECRET="kc-synthetic-https-secret-00002"

OUT_HTTP="$(printf '%s' "${DUMMY_HTTP_SECRET}" | sbx secret set-custom --sandbox "${CRED_SBX}" --host "${HOST_IP}" --env KUBECLAW_TEST_SECRET --placeholder 'kc-ph-{rand}' --value-stdin)"
echo "${OUT_HTTP}"
CUSTOM_PH="$(printf '%s\n' "${OUT_HTTP}" | grep -Eo 'kc-ph-[a-zA-Z0-9_-]+' | head -n1)"

OUT_HTTPS="$(printf '%s' "${DUMMY_HTTPS_SECRET}" | sbx secret set-custom --sandbox "${CRED_SBX}" --host postman-echo.com --env KUBECLAW_HTTPS_SECRET --placeholder 'kc-https-{rand}' --value-stdin)"
echo "${OUT_HTTPS}"
HTTPS_PH="$(printf '%s\n' "${OUT_HTTPS}" | grep -Eo 'kc-https-[a-zA-Z0-9_-]+' | head -n1)"

sbx secret set github --sandbox "${CRED_SBX}" --command 'printf %s ghp_synthetic_test_token_000001' --no-verify
sbx secret set anthropic --sandbox "${CRED_SBX}" --command 'printf %s sk-ant-synthetic-test-000001' --no-verify
sbx secret ls

sbx create --no-input --name "${CRED_SBX}" -t "${OPENCLAW_IMAGE}" shell
add_allow "${CRED_SBX}" "${HOST_IP}:${PORT},localhost:${PORT},postman-echo.com:443,httpbin.org:443"

sbx exec "${CRED_SBX}" sh -c "
  echo '--- Env vars inside microVM ---'
  env | grep -E 'KUBECLAW_TEST_SECRET|KUBECLAW_HTTPS_SECRET|GH_TOKEN|GITHUB_TOKEN|ANTHROPIC|OPENAI' | sort || true

  if env | grep -Fq '${DUMMY_HTTP_SECRET}'; then echo 'FAIL: http secret leaked in env'; exit 1; fi
  if env | grep -Fq '${DUMMY_HTTPS_SECRET}'; then echo 'FAIL: https secret leaked in env'; exit 1; fi
  if env | grep -Fq 'ghp_synthetic_test_token_000001'; then echo 'FAIL: github secret leaked in env'; exit 1; fi
  if env | grep -Fq 'sk-ant-synthetic-test-000001'; then echo 'FAIL: anthropic secret leaked in env'; exit 1; fi
  if grep -rFq '${DUMMY_HTTP_SECRET}' /etc /home/node /tmp /run 2>/dev/null; then echo 'FAIL: http secret leaked on fs'; exit 1; fi
  echo 'OK: no real secrets in env or /etc,/home/node,/tmp,/run'

  echo '--- 8a. HTTP proxy -> matching --host (${HOST_IP}:${PORT}) ---'
  curl -sS --max-time 5 -X POST \
    -H \"Authorization: Bearer \${KUBECLAW_TEST_SECRET}\" \
    -H \"X-Custom-Auth: \${KUBECLAW_TEST_SECRET}\" \
    -d \"body_tok=\${KUBECLAW_TEST_SECRET}\" \
    \"http://${HOST_IP}:${PORT}/match?q=\${KUBECLAW_TEST_SECRET}\"
  echo ''

  echo '--- 8b. Transparent (--noproxy *) -> matching --host (${HOST_IP}:${PORT}) ---'
  curl -sS --max-time 5 --noproxy '*' \
    -H \"Authorization: Bearer \${KUBECLAW_TEST_SECRET}\" \
    \"http://${HOST_IP}:${PORT}/transparent\" || true
  echo ''

  echo '--- 8c. HTTP proxy -> NON-matching host (host.docker.internal -> localhost:${PORT}) ---'
  curl -sS --max-time 5 \
    -H \"Authorization: Bearer \${KUBECLAW_TEST_SECRET}\" \
    -H \"X-Custom-Auth: \${KUBECLAW_TEST_SECRET}\" \
    \"http://host.docker.internal:${PORT}/non-matching\" || true
  echo ''

  echo '--- 8d. HTTPS proxy -> matching --host (postman-echo.com) ---'
  echo | openssl s_client -proxy gateway.docker.internal:3128 -connect postman-echo.com:443 -servername postman-echo.com 2>/dev/null | grep -E 'subject=|issuer=' || true
  curl -sS --max-time 8 -H \"Authorization: Bearer \${KUBECLAW_HTTPS_SECRET}\" https://postman-echo.com/headers || true
  echo ''

  echo '--- 8e. HTTPS proxy -> NON-matching host (httpbin.org) ---'
  curl -sS --max-time 8 -H \"Authorization: Bearer \${KUBECLAW_HTTPS_SECRET}\" https://httpbin.org/headers || true
  echo ''
"

rm_rule_resource "${CRED_SBX}" --resource "${HOST_IP}:${PORT},localhost:${PORT},postman-echo.com:443,httpbin.org:443"

log "9. Capture sbx policy logs for allowed and denied traffic"
sbx policy log "${NET_SBX}" --limit 25

log "10. Cleanup & post-run state check"
# Explicit cleanup happens in trap, but also verify clean state after manual cleanup of rules/secrets
sbx secret rm -f --sandbox "${CRED_SBX}" --placeholder "${CUSTOM_PH}" >/dev/null 2>&1 || true; CUSTOM_PH=""
sbx secret rm -f --sandbox "${CRED_SBX}" --placeholder "${HTTPS_PH}" >/dev/null 2>&1 || true; HTTPS_PH=""
sbx secret rm -f --sandbox "${CRED_SBX}" github >/dev/null 2>&1 || true
sbx secret rm -f --sandbox "${CRED_SBX}" anthropic >/dev/null 2>&1 || true
sbx rm --force "${NET_SBX}" >/dev/null 2>&1 || true
sbx rm --force "${CRED_SBX}" >/dev/null 2>&1 || true
if [ -n "${SRV_PID}" ]; then kill "${SRV_PID}" >/dev/null 2>&1 || true; SRV_PID=""; fi

sbx policy ls --wide
sbx secret ls
sbx ls
sbx policy check network api.github.com || true
echo "W0-P03 spike completed cleanly."
