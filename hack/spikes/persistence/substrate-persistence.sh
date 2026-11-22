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
RUSTFS_LOCAL_PORT="${RUSTFS_LOCAL_PORT:-19000}"
CLEANUP_INFRA="${CLEANUP_INFRA:-1}"

if ! command -v "${KUBECTL_ATE}" >/dev/null 2>&1; then
  echo "error: ${KUBECTL_ATE} not found" >&2
  exit 1
fi

if ! grep -q "${OPENCLAW_IMAGE}" "${SCRIPT_DIR}/actor-templates.yaml"; then
  echo "error: pinned ${OPENCLAW_IMAGE} not found in actor-templates.yaml" >&2
  exit 1
fi

TMP_TPL_DIR="$(mktemp -d "${TMPDIR:-/tmp}/w0p07-tpls.XXXXXX")"
PROXY_PID=""
RUSTFS_PF_PID=""

stop_proxy() {
  if [[ -n "${PROXY_PID:-}" ]]; then
    kill "${PROXY_PID}" 2>/dev/null || true
    wait "${PROXY_PID}" 2>/dev/null || true
    PROXY_PID=""
  fi
}

stop_rustfs_pf() {
  if [[ -n "${RUSTFS_PF_PID:-}" ]]; then
    kill "${RUSTFS_PF_PID}" 2>/dev/null || true
    wait "${RUSTFS_PF_PID}" 2>/dev/null || true
    RUSTFS_PF_PID=""
  fi
}

cleanup() {
  stop_proxy
  stop_rustfs_pf
  for actor in canary-mem-actor canary-rootfs-actor mediated-mem-actor crash-actor upgrade-actor; do
    "${KUBECTL_ATE}" --context "${CTX}" delete actor "${actor}" -a "${ATESPACE}" >/dev/null 2>&1 || true
  done
  for tpl in canary-memory canary-rootfs mediated-memory openclaw-v1 openclaw-v2; do
    "${KUBECTL_ATE}" --context "${CTX}" delete actor-template "${tpl}" -a "${ATESPACE}" >/dev/null 2>&1 || true
  done
  if [[ "${CLEANUP_INFRA}" == "1" ]]; then
    "${KUBECTL_ATE}" --context "${CTX}" delete atespace "${ATESPACE}" >/dev/null 2>&1 || true
    kubectl --context "${CTX}" delete -f "${SCRIPT_DIR}/workerpool.yaml" --ignore-not-found=true >/dev/null 2>&1 || true
  fi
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

start_rustfs_pf() {
  stop_rustfs_pf
  kubectl --context "${CTX}" -n ate-system port-forward svc/rustfs "${RUSTFS_LOCAL_PORT}:9000" >/tmp/w0p07-rustfs-pf.log 2>&1 &
  RUSTFS_PF_PID=$!
  for _ in $(seq 1 40); do
    if python3 -c "import socket; s=socket.create_connection(('127.0.0.1', ${RUSTFS_LOCAL_PORT}), 0.5); s.close()" 2>/dev/null; then
      return 0
    fi
    sleep 0.25
  done
  echo "ERROR: rustfs port-forward failed" >&2
  cat /tmp/w0p07-rustfs-pf.log >&2 || true
  return 1
}

inspect_actor_snapshots() {
  local actor="$1"
  local actor_uid="$2"
  local prefix="atespaces/${ATESPACE}/actors/${actor_uid}/snapshots/"
  python3 - "${RUSTFS_LOCAL_PORT}" "${prefix}" "${actor}" <<'PY'
import datetime, hashlib, hmac, subprocess, sys, urllib.parse, urllib.request, xml.etree.ElementTree as ET

port, prefix, actor = sys.argv[1], sys.argv[2], sys.argv[3]
access_key = "rustfsadmin"
secret_key = "rustfsadmin"
bucket = "ate-snapshots"
region = "us-east-1"

def s3_get(path, query=""):
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    host = f"127.0.0.1:{port}"
    payload_hash = hashlib.sha256(b"").hexdigest()
    canonical_headers = f"host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_req = f"GET\n{path}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    str_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canonical_req.encode()).hexdigest()}"
    def sign(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
    k_date = sign(("AWS4" + secret_key).encode(), date_stamp)
    k_region = sign(k_date, region)
    k_svc = sign(k_region, "s3")
    k_sig = sign(k_svc, "aws4_request")
    sig = hmac.new(k_sig, str_to_sign.encode(), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
    url = f"http://{host}{path}" + (f"?{query}" if query else "")
    req = urllib.request.Request(url, headers={
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": auth,
    })
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()

q = urllib.parse.urlencode({"list-type": "2", "prefix": prefix})
xml_bytes = s3_get(f"/{bucket}", q)
root = ET.fromstring(xml_bytes)
ns = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}
keys = [el.text for el in root.findall(".//s3:Contents/s3:Key", ns)]

canaries = {
    "ENV": b"KUBECLAW_CANARY_ENV_SECRET_9911",
    "HEAP": b"KUBECLAW_CANARY_HEAP_SECRET_9911",
    "TMP": b"KUBECLAW_CANARY_TMP_SECRET_9911",
    "STATE": b"KUBECLAW_CANARY_STATE_SECRET_9911",
    "PLACEHOLDER": b"kc-ph-0000",
}
hits = {k: [] for k in canaries}

for key in sorted(keys):
    raw = s3_get("/" + bucket + "/" + urllib.parse.quote(key, safe="/"))
    data = raw
    decomp_note = ""
    if key.endswith(".zstd"):
        payload = raw[12:] if raw.startswith(b"ATESPRSE") else raw
        p = subprocess.run(["zstd", "-dc"], input=payload, capture_output=True)
        if p.returncode == 0:
            data = p.stdout
            fmt = "ATESPRSE+zstd" if raw.startswith(b"ATESPRSE") else "zstd"
            decomp_note = f" ({fmt} -> {len(data)}B)"
        else:
            decomp_note = f" (zstd-err={p.returncode})"
    rel = key[len(prefix):]
    print(f"  {rel}: {len(raw)}B{decomp_note}")
    if rel.endswith("manifest.json"):
        print("  --- manifest.json ---")
        print(data.decode("utf-8", errors="replace").strip())
        print("  ---------------------")
    for cname, needle in canaries.items():
        if needle in data:
            hits[cname].append(rel)

print(f"Summary for {actor}:")
for cname, matched in hits.items():
    print(f"  {cname}: {len(matched)} file(s) -> {matched}")
PY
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
        s = line.strip()
        if s.startswith("#"):
            continue
        if s.startswith("name:"):
            name = s.split(":", 1)[1].strip()
            break
    if not name:
        continue
    (out_dir / f"{i:02d}-{name}.yaml").write_text(doc + "\n")
PY
ls -1 "${TMP_TPL_DIR}"

for f in "${TMP_TPL_DIR}"/*.yaml; do
  tpl_name="$(basename "${f}" .yaml | sed 's/^[0-9][0-9]-//')"
  if ! "${KUBECTL_ATE}" --context "${CTX}" get actor-template "${tpl_name}" -a "${ATESPACE}" >/dev/null 2>&1; then
    "${KUBECTL_ATE}" --context "${CTX}" create actor-template -f "${f}"
  fi
  wait_golden "${tpl_name}"
done

start_rustfs_pf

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
  echo "--- Inspecting rustfs decompressed S3 snapshot artifacts for ${actor} (uid=${actor_uid}) ---"
  inspect_actor_snapshots "${actor}" "${actor_uid}"
done

stop_rustfs_pf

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

worker_pod="$("${KUBECTL_ATE}" --context "${CTX}" get actor crash-actor -a "${ATESPACE}" -o json | python3 -c 'import sys,json; print(json.load(sys.stdin)["status"]["workerAssignment"]["workerPod"])')"
echo "Deleting assigned worker pod: ${worker_pod}"
kubectl --context "${CTX}" -n "${NS}" delete pod "${worker_pod}" --grace-period=0 --force
for i in $(seq 1 20); do
  actor_state="$("${KUBECTL_ATE}" --context "${CTX}" get actor crash-actor -a "${ATESPACE}" -o json | python3 -c 'import sys,json; print(json.load(sys.stdin)["status"]["state"])')"
  if [[ "${actor_state}" == "ACTOR_STATE_CRASHED" ]]; then
    echo "crash-actor observed ACTOR_STATE_CRASHED after ${i}s"
    break
  fi
  sleep 1
done
kubectl --context "${CTX}" -n "${NS}" rollout status deploy/w0p07-pool --timeout=120s
"${KUBECTL_ATE}" --context "${CTX}" get actor crash-actor -a "${ATESPACE}" -o yaml | grep -E "state:|crash|message" || true
"${KUBECTL_ATE}" --context "${CTX}" revert actor crash-actor -a "${ATESPACE}"
"${KUBECTL_ATE}" --context "${CTX}" resume actor crash-actor -a "${ATESPACE}"
start_proxy crash-actor
echo "After crash + revert + resume:"
after_crash="$(curl -sf "http://127.0.0.1:${LOCAL_PROXY_PORT}/read")"
echo "${after_crash}"
stop_proxy
python3 - "${after_crash}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["durable"] == "checkpoint-v1", f"expected durable=checkpoint-v1, got {d}"
assert d["memCounter"] == 1, f"expected memCounter=1, got {d}"
assert d["tmp"] == "tmp-checkpoint-v1", f"expected tmp=tmp-checkpoint-v1, got {d}"
print("OK: crash + revert + resume restored last sync checkpoint (uncheckpointed write discarded)")
PY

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
after_upgrade="$(curl -sf "http://127.0.0.1:${LOCAL_PROXY_PORT}/read")"
echo "${after_upgrade}"
stop_proxy
python3 - "${after_upgrade}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["templateVer"] == "v2", f"expected templateVer=v2, got {d}"
assert d["durable"] == "durable-across-template-upgrade", f"expected durable preserved, got {d}"
assert d["memCounter"] == 0, f"expected memCounter=0 (cold boot on template upgrade), got {d}"
assert d["tmp"] is None, f"expected /tmp cleared on template upgrade, got {d}"
print("OK: template upgrade cold-booted v2, preserved durableDir (/home/node/.openclaw), wiped /tmp and process memory")
PY

log "5. Spike completed cleanly"
