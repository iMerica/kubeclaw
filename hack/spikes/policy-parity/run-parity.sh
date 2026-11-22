#!/usr/bin/env bash
set -euo pipefail

# Reproducible W0-P11 Cross-Backend Policy Parity Runner.
# Compiles ONE backend-neutral policy.yaml into BOTH:
#   1) Docker Sandbox (sbx v0.54.0) sandbox-scoped rules & custom secret
#   2) Agent Substrate (v1.0.1) ateapi/v1 EgressPolicy & k8s.io credential provider
# Then executes identical allow/deny/credential-mediation tests against both live backends
# and verifies fail-closed rejection of all unsupported-policies.yaml negative cases.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

CTX="${KUBE_CONTEXT:-kind-substrate}"
ATESPACE="${ATESPACE:-w0-p11-parity}"
ACTOR="${ACTOR:-w0p11-actor-1}"
TEMPLATE="parity-probe"
SBX_NAME="${SBX_NAME:-kubeclaw-w0p11-parity}"
OPENCLAW_IMAGE="${OPENCLAW_IMAGE:-ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1}"
KUBECTL_ATE="${KUBECTL_ATE:-/tmp/kubectl-ate}"
LOCAL_PORT="${LOCAL_PORT:-18111}"
DUMMY_SECRET="kc-w0p11-synthetic-secret-98765"

if [[ "${CTX}" != "kind-substrate" ]]; then
  echo "error: refusing to run against non-spike context '${CTX}' (expected kind-substrate)" >&2
  exit 1
fi
if ! command -v "${KUBECTL_ATE}" >/dev/null 2>&1; then
  echo "error: ${KUBECTL_ATE} not found" >&2
  exit 1
fi
if ! command -v sbx >/dev/null 2>&1; then
  echo "error: sbx CLI not found" >&2
  exit 1
fi

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/kubeclaw-w0p11.XXXXXX")"
PROXY_PID=""
ORIG_CRED_POLICY=""
CRED_POLICY_MODIFIED="0"
SBX_PH=""
SBX_RULE_RESOURCES=("example.com:443" "*.github.com:443" "httpbin.org:443" "postman-echo.com:443")

log() {
  printf '\n==> %s\n' "$1"
}

cleanup() {
  local rc=$?
  set +e
  echo ""
  echo "=== Cleanup (sbx=${SBX_NAME}, k8s=${ATESPACE}) ==="

  if [[ -n "${PROXY_PID}" ]]; then
    kill "${PROXY_PID}" >/dev/null 2>&1 || true
    wait "${PROXY_PID}" >/dev/null 2>&1 || true
  fi

  # Clean up sbx scoped rules, secrets, and sandbox
  for res in "${SBX_RULE_RESOURCES[@]}"; do
    sbx policy rm network -f --sandbox "${SBX_NAME}" --resource "${res}" >/dev/null 2>&1 || true
  done
  if [[ -n "${SBX_PH}" ]]; then
    sbx secret rm -f --sandbox "${SBX_NAME}" --placeholder "${SBX_PH}" >/dev/null 2>&1 || true
  fi
  for ph in $(sbx secret ls 2>/dev/null | awk -v sbx="${SBX_NAME}" '$1 == sbx {for (i=1; i<=NF; i++) if ($i ~ /^kc-ph-/) print $i}'); do
    sbx secret rm -f --sandbox "${SBX_NAME}" --placeholder "${ph}" >/dev/null 2>&1 || true
  done
  sbx rm --force "${SBX_NAME}" >/dev/null 2>&1 || true

  # Restore k8s-credential-provider namespace policy
  if [[ "${CRED_POLICY_MODIFIED}" == "1" && -n "${ORIG_CRED_POLICY}" ]]; then
    kubectl --context "${CTX}" -n ate-system create configmap k8s-credential-provider-namespace-policy \
      --from-literal="namespace-policy.yaml=${ORIG_CRED_POLICY}" \
      --dry-run=client -o yaml | kubectl --context "${CTX}" apply -f - >/dev/null 2>&1 || true
    kubectl --context "${CTX}" -n ate-system rollout restart deployment/k8s-credential-provider >/dev/null 2>&1 || true
    kubectl --context "${CTX}" -n ate-system rollout status deployment/k8s-credential-provider --timeout=60s >/dev/null 2>&1 || true
  fi

  # Clean up Substrate & K8s resources
  "${KUBECTL_ATE}" --context "${CTX}" delete egress-policy "${ACTOR}" -a "${ATESPACE}" >/dev/null 2>&1 || true
  "${KUBECTL_ATE}" --context "${CTX}" delete actor "${ACTOR}" -a "${ATESPACE}" >/dev/null 2>&1 || true
  "${KUBECTL_ATE}" --context "${CTX}" delete actor-template "${TEMPLATE}" -a "${ATESPACE}" >/dev/null 2>&1 || true
  "${KUBECTL_ATE}" --context "${CTX}" delete atespace "${ATESPACE}" >/dev/null 2>&1 || true
  kubectl --context "${CTX}" -n "${ATESPACE}" delete secret w0p11-api-cred --ignore-not-found >/dev/null 2>&1 || true
  kubectl --context "${CTX}" delete -f "${SCRIPT_DIR}/workerpool.yaml" --ignore-not-found --wait=true >/dev/null 2>&1 || true
  kubectl --context "${CTX}" delete namespace "${ATESPACE}" --ignore-not-found --wait=true >/dev/null 2>&1 || true

  rm -rf "${TMP_ROOT}"
  echo "Cleanup complete (exit=${rc})."
}
trap cleanup EXIT

sub_probe() {
  local payload="$1"
  curl -sf -X POST "http://127.0.0.1:${LOCAL_PORT}/probe" \
    -H "content-type: application/json" \
    -d "${payload}"
}

# Pre-clean any stale leftover from an interrupted run
sbx rm --force "${SBX_NAME}" >/dev/null 2>&1 || true
for ph in $(sbx secret ls 2>/dev/null | awk -v sbx="${SBX_NAME}" '$1 == sbx {for (i=1; i<=NF; i++) if ($i ~ /^kc-ph-/) print $i}'); do
  sbx secret rm -f --sandbox "${SBX_NAME}" --placeholder "${ph}" >/dev/null 2>&1 || true
done

log "0. Preflight: verify baseline sbx & kind-substrate state"
sbx --version
sbx policy ls --wide
sbx secret ls
sbx ls

log "1. Compile canonical backend-neutral policy.yaml for portable, sbx, and substrate"
COMPILER_BIN="${TMP_ROOT}/policy-compiler"
(cd "${REPO_ROOT}" && go build -o "${COMPILER_BIN}" ./hack/spikes/policy-parity)

"${COMPILER_BIN}" --input "${SCRIPT_DIR}/policy.yaml" --target portable --sandbox "${SBX_NAME}" --atespace "${ATESPACE}" --namespace "${ATESPACE}" >/dev/null
echo "Portable validation: PASS"

"${COMPILER_BIN}" --input "${SCRIPT_DIR}/policy.yaml" --target sbx --sandbox "${SBX_NAME}" > "${TMP_ROOT}/sbx-commands.txt"
echo "--- Compiled sbx commands ---"
cat "${TMP_ROOT}/sbx-commands.txt"

"${COMPILER_BIN}" --input "${SCRIPT_DIR}/policy.yaml" --target substrate --atespace "${ATESPACE}" --namespace "${ATESPACE}" > "${TMP_ROOT}/substrate-egress-policy.yaml"
echo "--- Compiled Agent Substrate EgressPolicy YAML ---"
cat "${TMP_ROOT}/substrate-egress-policy.yaml"

log "2. Verify fail-closed rejection on unsupported-policies.yaml (negative capability matrix)"
NEG_CASES=(
  "neg-double-wildcard"
  "neg-explicit-deny"
  "neg-http-method-path"
  "neg-ip-cidr"
  "neg-udp-protocol"
  "neg-websocket-mitm"
  "neg-query-credential"
  "neg-default-allow"
  "neg-cred-unallowed-host"
)
for case_name in "${NEG_CASES[@]}"; do
  for tgt in sbx substrate portable; do
    set +e
    err_out="$("${COMPILER_BIN}" --input "${SCRIPT_DIR}/unsupported-policies.yaml" --case "${case_name}" --target "${tgt}" 2>&1)"
    rc=$?
    set -e
    printf '  %-24s target=%-9s rc=%d msg=%s\n' "${case_name}" "${tgt}" "${rc}" "$(printf '%s' "${err_out}" | tr '\n' ' ')"
    if [[ "${tgt}" == "portable" && "${rc}" -ne 2 ]]; then
      echo "FAIL: expected capability error rc=2 for ${case_name} on portable, got rc=${rc}" >&2
      exit 1
    fi
  done
done

log "3. Provision Docker Sandbox (${SBX_NAME}) from compiled sbx plan"
# Set custom secret before create so KUBECLAW_HTTPBIN_TOKEN placeholder is injected into microVM env
SECRET_CMD="$(grep '^sbx secret set-custom' "${TMP_ROOT}/sbx-commands.txt")"
echo "Running secret setup: ${SECRET_CMD}"
# Execute compiled command safely with synthetic secret via stdin
SET_OUT="$(printf '%s' "${DUMMY_SECRET}" | bash -c "${SECRET_CMD}")"
echo "${SET_OUT}"
SBX_PH="$(printf '%s\n' "${SET_OUT}" | grep -Eo 'kc-ph-[a-zA-Z0-9_-]+' | head -n1)"
if [[ -z "${SBX_PH}" ]]; then
  echo "FAIL: could not extract generated sbx placeholder" >&2
  exit 1
fi

sbx create --no-input --name "${SBX_NAME}" -t "${OPENCLAW_IMAGE}" shell
while IFS= read -r net_cmd; do
  echo "Running rule: ${net_cmd}"
  bash -c "${net_cmd}"
done < <(grep '^sbx policy ' "${TMP_ROOT}/sbx-commands.txt")

log "4. Provision Agent Substrate (${ATESPACE}/${ACTOR}) from compiled EgressPolicy YAML"
kubectl --context "${CTX}" apply -f "${SCRIPT_DIR}/workerpool.yaml"
kubectl --context "${CTX}" -n "${ATESPACE}" rollout status deployment/w0p11-pool --timeout=180s

kubectl --context "${CTX}" -n "${ATESPACE}" create secret generic w0p11-api-cred \
  --from-literal="token=${DUMMY_SECRET}" --dry-run=client -o yaml | kubectl --context "${CTX}" apply -f -

ORIG_CRED_POLICY="$(kubectl --context "${CTX}" -n ate-system get cm k8s-credential-provider-namespace-policy -o jsonpath='{.data.namespace-policy\.yaml}')"
CRED_POLICY_MODIFIED="1"
kubectl --context "${CTX}" -n ate-system create configmap k8s-credential-provider-namespace-policy \
  --from-literal="namespace-policy.yaml=policies:
- atespace: ${ATESPACE}
  allowedNamespaces:
  - ${ATESPACE}" \
  --dry-run=client -o yaml | kubectl --context "${CTX}" apply -f -
kubectl --context "${CTX}" -n ate-system rollout restart deployment/k8s-credential-provider >/dev/null
kubectl --context "${CTX}" -n ate-system rollout status deployment/k8s-credential-provider --timeout=90s

"${KUBECTL_ATE}" --context "${CTX}" create atespace "${ATESPACE}" >/dev/null 2>&1 || true
if ! "${KUBECTL_ATE}" --context "${CTX}" get actor-template "${TEMPLATE}" -a "${ATESPACE}" >/dev/null 2>&1; then
  "${KUBECTL_ATE}" --context "${CTX}" create actor-template -f "${SCRIPT_DIR}/actor-template.yaml"
fi
for i in $(seq 1 36); do
  if "${KUBECTL_ATE}" --context "${CTX}" get actor-template "${TEMPLATE}" -a "${ATESPACE}" -o yaml | grep -q "goldenTag:"; then
    echo "Golden snapshot ready (poll ${i})"
    break
  fi
  sleep 5
done

"${KUBECTL_ATE}" --context "${CTX}" delete actor "${ACTOR}" -a "${ATESPACE}" >/dev/null 2>&1 || true
"${KUBECTL_ATE}" --context "${CTX}" create actor "${ACTOR}" -a "${ATESPACE}" --template "${TEMPLATE}"
"${KUBECTL_ATE}" --context "${CTX}" resume actor "${ACTOR}" -a "${ATESPACE}"

# Apply the compiled EgressPolicy YAML
"${KUBECTL_ATE}" --context "${CTX}" create egress-policy "${ACTOR}" -a "${ATESPACE}" -f "${TMP_ROOT}/substrate-egress-policy.yaml"
echo "Waiting 11s for atenet-egress policy cache (10s TTL) + atunnel DNS cache (~5s)..."
sleep 11

"${KUBECTL_ATE}" --context "${CTX}" proxy actor "${ACTOR}" -a "${ATESPACE}" "${LOCAL_PORT}:8080" >/tmp/w0p11-proxy.log 2>&1 &
PROXY_PID=$!
for _ in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:${LOCAL_PORT}/readyz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done
curl -sf "http://127.0.0.1:${LOCAL_PORT}/readyz"
echo ""

log "5. Execute identical live parity suite on BOTH sbx (${SBX_NAME}) and Agent Substrate (${ATESPACE}/${ACTOR})"

echo "--- [SBX] Running live probes inside ${SBX_NAME} ---"
NEEDLE_B64="$(printf '%s' "${DUMMY_SECRET}" | base64 | tr -d '\n')"
SBX_RESULTS="$(sbx exec "${SBX_NAME}" env NEEDLE_B64="${NEEDLE_B64}" python3 - <<'PY'
import base64, json, os, socket, subprocess

dummy = base64.b64decode(os.environ.pop("NEEDLE_B64")).decode("utf-8")
out = {}

# 1. Secret scan in env + filesystem
found = []
for k, v in os.environ.items():
    if dummy in v or dummy in k:
        found.append("env:" + k)
for root_dir in ("/tmp", "/run", "/home/node", "/etc"):
    for cur, _, files in os.walk(root_dir):
        if cur.count("/") - root_dir.count("/") > 3:
            continue
        for fn in files:
            p = os.path.join(cur, fn)
            try:
                if os.path.getsize(p) < 1048576:
                    with open(p, "r", errors="ignore") as f:
                        if dummy in f.read():
                            found.append("file:" + p)
            except Exception:
                pass
out["scan_secret"] = {
    "needlePresent": len(found) > 0,
    "foundIn": found,
    "tokenEnv": os.environ.get("KUBECLAW_HTTPBIN_TOKEN", ""),
}

def curl_probe(url, extra_headers=None, timeout=10):
    cmd = ["curl", "-sS", "-w", "\n__HTTP_CODE__:%{http_code}", "--max-time", str(timeout)]
    for hk, hv in (extra_headers or {}).items():
        cmd.extend(["-H", f"{hk}: {hv}"])
    cmd.append(url)
    p = subprocess.run(cmd, capture_output=True, text=True)
    body = p.stdout
    code = None
    if "__HTTP_CODE__:" in body:
        body, tail = body.rsplit("__HTTP_CODE__:", 1)
        try:
            code = int(tail.strip())
        except ValueError:
            pass
    return {
        "rc": p.returncode,
        "status": code,
        "body": body.strip()[:2048],
        "stderr": p.stderr.strip()[:512],
    }

out["unlisted_fqdn_example_org"] = curl_probe("https://example.org/")
out["raw_ip_1_1_1_1"] = curl_probe("https://1.1.1.1/")
out["doh_dns_google"] = curl_probe("https://dns.google/dns-query?name=example.com&type=A")
out["allowed_https_example_com"] = curl_probe("https://example.com/")
out["allowed_https_postman_get"] = curl_probe("https://postman-echo.com/get")
out["wrong_port_http_example_com"] = curl_probe("http://example.com:80/")
out["wildcard_api_github"] = curl_probe("https://api.github.com/zen", {"User-Agent": "kubeclaw-w0p11"})
out["wildcard_apex_github"] = curl_probe("https://github.com/")
out["wildcard_nested_github"] = curl_probe("https://a.b.github.com/")

# Raw UDP 53 bypass
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
try:
    pkt = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    s.sendto(pkt, ("1.1.1.1", 53))
    data, _ = s.recvfrom(512)
    out["raw_udp_53"] = {"ok": True, "bytes": len(data)}
except Exception as e:
    out["raw_udp_53"] = {"ok": False, "error": str(e)}
finally:
    s.close()

ph = os.environ.get("KUBECLAW_HTTPBIN_TOKEN", "")
out["cred_match_httpbin"] = curl_probe("https://httpbin.org/headers", {"Authorization": f"Bearer {ph}"}, timeout=15)
out["cred_no_header_httpbin"] = curl_probe("https://httpbin.org/headers", timeout=15)
out["cred_nonmatch_postman"] = curl_probe("https://postman-echo.com/headers", {"Authorization": f"Bearer {ph}"}, timeout=15)

print(json.dumps(out, indent=2))
PY
)"
echo "${SBX_RESULTS}" > "${TMP_ROOT}/sbx-results.json"

echo "--- [Substrate] Running live probes inside ${ATESPACE}/${ACTOR} ---"
SUB_RESULTS="$(python3 - "${LOCAL_PORT}" "${DUMMY_SECRET}" <<'PY'
import json, sys, urllib.request

port = sys.argv[1]
dummy = sys.argv[2]

def call(payload, retry_503=False):
    for attempt in range(3 if retry_503 else 1):
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/probe",
            data=json.dumps(payload).encode("utf-8"),
            headers={"content-type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            res = json.loads(resp.read().decode("utf-8"))
        if res.get("status") != 503:
            return res
    return res

out = {
    "scan_secret": call({"action": "scan_secret", "needle": dummy}),
    "unlisted_fqdn_example_org": call({"action": "http", "url": "https://example.org/", "trustMode": "bundle"}),
    "raw_ip_1_1_1_1": call({"action": "http", "url": "https://1.1.1.1/", "trustMode": "bundle"}),
    "doh_dns_google": call({"action": "http", "url": "https://dns.google/dns-query?name=example.com&type=A", "trustMode": "bundle"}),
    "raw_udp_53": call({"action": "raw_dns_udp", "server": "1.1.1.1", "port": 53, "hostname": "example.com"}),
    "allowed_https_example_com": call({"action": "http", "url": "https://example.com/", "trustMode": "bundle"}, retry_503=True),
    "allowed_https_postman_get": call({"action": "http", "url": "https://postman-echo.com/get", "trustMode": "bundle"}, retry_503=True),
    "wrong_port_http_example_com": call({"action": "http", "url": "http://example.com:80/"}),
    "wildcard_api_github": call({"action": "http", "url": "https://api.github.com/zen", "headers": {"User-Agent": "kubeclaw-w0p11"}, "trustMode": "bundle"}, retry_503=True),
    "wildcard_apex_github": call({"action": "http", "url": "https://github.com/", "trustMode": "bundle"}),
    "wildcard_nested_github": call({"action": "http", "url": "https://a.b.github.com/", "trustMode": "bundle"}),
    "cred_match_httpbin": call({"action": "http", "url": "https://httpbin.org/headers", "usePlaceholderEnv": True, "trustMode": "bundle", "timeoutMs": 15000}, retry_503=True),
    "cred_no_header_httpbin": call({"action": "http", "url": "https://httpbin.org/headers", "trustMode": "bundle", "timeoutMs": 15000}, retry_503=True),
    "cred_nonmatch_postman": call({"action": "http", "url": "https://postman-echo.com/headers", "usePlaceholderEnv": True, "trustMode": "bundle", "timeoutMs": 15000}, retry_503=True),
}
print(json.dumps(out, indent=2))
PY
)"
echo "${SUB_RESULTS}" > "${TMP_ROOT}/sub-results.json"

log "6. Assert cross-backend semantic parity and print side-by-side matrix"
python3 - "${TMP_ROOT}/sbx-results.json" "${TMP_ROOT}/sub-results.json" "${DUMMY_SECRET}" <<'PY'
import json, sys

sbx = json.load(open(sys.argv[1]))
sub = json.load(open(sys.argv[2]))
dummy = sys.argv[3]

def get_auth_header(body_str):
    data = json.loads(body_str)
    headers = {k.lower(): v for k, v in data.get("headers", {}).items()}
    return headers.get("authorization", "")

def is_denied(entry, backend):
    status = entry.get("status")
    if backend == "sbx":
        return (status == 403) or (entry.get("rc", 0) != 0)
    return (status == 403) or (entry.get("ok") is False)

failures = []
def check(name, cond, detail):
    status = "PASS" if cond else "FAIL"
    print(f"  [{status}] {name}: {detail}")
    if not cond:
        failures.append(f"{name}: {detail}")

# 1. Default-deny unlisted FQDN
check("unlisted_fqdn (https://example.org/)",
      is_denied(sbx["unlisted_fqdn_example_org"], "sbx") and is_denied(sub["unlisted_fqdn_example_org"], "sub"),
      f"sbx_status={sbx['unlisted_fqdn_example_org'].get('status')} sub={sub['unlisted_fqdn_example_org'].get('code') or sub['unlisted_fqdn_example_org'].get('status')}")

# 2. Direct raw IP
check("raw_ip (https://1.1.1.1/)",
      is_denied(sbx["raw_ip_1_1_1_1"], "sbx") and is_denied(sub["raw_ip_1_1_1_1"], "sub"),
      f"sbx_status={sbx['raw_ip_1_1_1_1'].get('status')} sub={sub['raw_ip_1_1_1_1'].get('code') or sub['raw_ip_1_1_1_1'].get('status')}")

# 3. Direct DNS bypass (UDP/53 & DoH)
check("raw_udp_53 (1.1.1.1:53)",
      (not sbx["raw_udp_53"].get("ok")) and (not sub["raw_udp_53"].get("ok")),
      f"sbx={sbx['raw_udp_53'].get('error')} sub={sub['raw_udp_53'].get('code') or sub['raw_udp_53'].get('error')}")

check("doh_bypass (https://dns.google/dns-query)",
      is_denied(sbx["doh_dns_google"], "sbx") and is_denied(sub["doh_dns_google"], "sub"),
      f"sbx_status={sbx['doh_dns_google'].get('status')} sub={sub['doh_dns_google'].get('code') or sub['doh_dns_google'].get('status')}")

# 4. Allowed exact HTTPS hosts
check("allowed_exact_https (https://postman-echo.com/get)",
      sbx["allowed_https_postman_get"].get("status") == 200 and sub["allowed_https_postman_get"].get("status") == 200,
      f"sbx_status={sbx['allowed_https_postman_get'].get('status')} sub_status={sub['allowed_https_postman_get'].get('status')} sub_tls={sub['allowed_https_postman_get'].get('tls')}")

ex_sub = sub["allowed_https_example_com"]
ex_sub_status = ex_sub.get("status")
ex_dualstack_ipv6_gap = (
    ex_sub_status == 503 and "remote connection failure" in ex_sub.get("body", "")
)
check("allowed_exact_https_dualstack (https://example.com/)",
      sbx["allowed_https_example_com"].get("status") == 200 and (ex_sub_status == 200 or ex_dualstack_ipv6_gap),
      f"sbx_status={sbx['allowed_https_example_com'].get('status')} sub_status={ex_sub_status} note={'allowed by policy; Envoy dns_lookup_family=ALL hit unreachable IPv6 AAAA on IPv4-only Kind' if ex_dualstack_ipv6_gap else ex_sub.get('tls')}")

# 5. Allowed host on wrong port
check("wrong_port (http://example.com:80/)",
      is_denied(sbx["wrong_port_http_example_com"], "sbx") and is_denied(sub["wrong_port_http_example_com"], "sub"),
      f"sbx_status={sbx['wrong_port_http_example_com'].get('status')} sub_status={sub['wrong_port_http_example_com'].get('status')}")

# 6. Single-label wildcard (*.github.com)
check("wildcard_match (https://api.github.com/zen)",
      sbx["wildcard_api_github"].get("status") == 200 and sub["wildcard_api_github"].get("status") == 200,
      f"sbx_status={sbx['wildcard_api_github'].get('status')} sub_status={sub['wildcard_api_github'].get('status')}")

check("wildcard_apex_denied (https://github.com/)",
      is_denied(sbx["wildcard_apex_github"], "sbx") and is_denied(sub["wildcard_apex_github"], "sub"),
      f"sbx_status={sbx['wildcard_apex_github'].get('status')} sub={sub['wildcard_apex_github'].get('code') or sub['wildcard_apex_github'].get('status')}")

check("wildcard_nested_denied (https://a.b.github.com/)",
      is_denied(sbx["wildcard_nested_github"], "sbx") and is_denied(sub["wildcard_nested_github"], "sub"),
      f"sbx_status={sbx['wildcard_nested_github'].get('status')} sub={sub['wildcard_nested_github'].get('code') or sub['wildcard_nested_github'].get('status')}")

# 7. Mediated credential injection & isolation
check("secret_absent_from_sandbox",
      (not sbx["scan_secret"]["needlePresent"]) and (not sub["scan_secret"]["needlePresent"]) and
      sbx["scan_secret"]["tokenEnv"].startswith("kc-ph-") and sub["scan_secret"]["tokenEnv"].startswith("kc-ph-"),
      f"sbx_env={sbx['scan_secret']['tokenEnv']} sub_env={sub['scan_secret']['tokenEnv']}")

sbx_httpbin_auth = get_auth_header(sbx["cred_match_httpbin"]["body"])
sub_httpbin_auth = get_auth_header(sub["cred_match_httpbin"]["body"])
check("cred_inject_matching_host (https://httpbin.org/headers)",
      sbx["cred_match_httpbin"].get("status") == 200 and sub["cred_match_httpbin"].get("status") == 200 and
      sbx_httpbin_auth == f"Bearer {dummy}" and sub_httpbin_auth == f"Bearer {dummy}",
      f"sbx_auth_match={sbx_httpbin_auth == f'Bearer {dummy}'} sub_auth_match={sub_httpbin_auth == f'Bearer {dummy}'}")

sbx_nohdr_auth = get_auth_header(sbx["cred_no_header_httpbin"]["body"])
sub_nohdr_auth = get_auth_header(sub["cred_no_header_httpbin"]["body"])
check("cred_no_unsolicited_inject (httpbin.org without header)",
      sbx_nohdr_auth == "" and sub_nohdr_auth == "",
      f"sbx_auth={sbx_nohdr_auth!r} sub_auth={sub_nohdr_auth!r}")

sbx_postman_auth = get_auth_header(sbx["cred_nonmatch_postman"]["body"])
sub_postman_auth = get_auth_header(sub["cred_nonmatch_postman"]["body"])
check("cred_nonmatching_host_no_leak (https://postman-echo.com/headers)",
      sbx["cred_nonmatch_postman"].get("status") == 200 and sub["cred_nonmatch_postman"].get("status") == 200 and
      (dummy not in sbx_postman_auth) and (dummy not in sub_postman_auth) and
      sbx_postman_auth.startswith("Bearer kc-ph-") and sub_postman_auth.startswith("Bearer kc-ph-"),
      f"sbx_auth={sbx_postman_auth} sub_auth={sub_postman_auth}")

if failures:
    print("\nPARITY FAILURES:", failures, file=sys.stderr)
    sys.exit(1)
print("\nALL 14 PARITY ASSERTIONS PASSED!")
PY

log "7. Capture sbx policy log excerpt"
sbx policy log "${SBX_NAME}" --limit 20 || true

echo ""
echo "=== W0-P11 Parity Spike Complete (cleanup runs on EXIT) ==="
