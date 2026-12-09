#!/usr/bin/env bash
# Writes the kubeconfig and ClusterHandoff file for a Pulumi stack, then runs the IaC-side
# readiness verify (kubectl only). See HANDOFF-CONTRACT sections 1 and 3.
# `kubeclaw doctor` does not check a bare cluster, so this verify is the readiness gate.
# Never prints secret values: kubeconfig and handoff data go straight to mode 0600 files.
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: handoff.sh <stack> [options]

  --pulumi-dir DIR   Pulumi project directory (default: <repo>/iac/pulumi)
  --out-dir DIR      Output directory (default: ~/.kubeclaw/clusters)
  --skip-cni-probe   Skip the negative-egress NetworkPolicy probe
  --no-verify        Write files only
  -h, --help         Show this help

Env: BUSYBOX_IMAGE (default busybox:1.37.0) for the CNI probe.
USAGE
}

fail() { printf 'handoff: %s\n' "$*" >&2; exit 1; }

stack=""
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
pulumi_dir="${script_dir}/../pulumi"
out_dir="${HOME}/.kubeclaw/clusters"
skip_cni=0
verify=1
busybox_image="${BUSYBOX_IMAGE:-busybox:1.37.0}"

while [ $# -gt 0 ]; do
  case "$1" in
    --pulumi-dir) [ $# -ge 2 ] || fail "--pulumi-dir needs a value"; pulumi_dir="$2"; shift 2 ;;
    --out-dir) [ $# -ge 2 ] || fail "--out-dir needs a value"; out_dir="$2"; shift 2 ;;
    --skip-cni-probe) skip_cni=1; shift ;;
    --no-verify) verify=0; shift ;;
    -h | --help) usage; exit 0 ;;
    -*) usage >&2; fail "unknown option: $1" ;;
    *) [ -z "$stack" ] || fail "only one stack allowed"; stack="$1"; shift ;;
  esac
done
[ -n "$stack" ] || { usage >&2; fail "stack is required"; }
case "$stack" in *[!A-Za-z0-9._-]*) fail "invalid stack name" ;; esac

for tool in pulumi jq kubectl; do
  command -v "$tool" >/dev/null 2>&1 || fail "missing required tool: $tool"
done

umask 077
mkdir -p "$out_dir"
chmod 700 "$out_dir"
out_dir="$(cd "$out_dir" && pwd)"
kubeconfig_path="${out_dir}/${stack}.kubeconfig"
handoff_path="${out_dir}/${stack}.yaml"

# Holds secrets. Never echoed.
outputs="$(cd "$pulumi_dir" && pulumi stack output --json --show-secrets --stack "$stack")" \
  || fail "pulumi stack output failed for stack ${stack}"

has_output() { printf '%s' "$outputs" | jq -e --arg k "$1" 'has($k) and .[$k] != null' >/dev/null; }
has_output kubeconfig || fail "stack output 'kubeconfig' missing"
has_output handoff || fail "stack output 'handoff' missing"

printf '%s' "$outputs" | jq -r '.kubeconfig' >"${kubeconfig_path}.tmp"
chmod 600 "${kubeconfig_path}.tmp"
mv "${kubeconfig_path}.tmp" "$kubeconfig_path"

# The handoff object holds no secret values. JSON is valid YAML; use yq for block style if present.
handoff_json="$(printf '%s' "$outputs" | jq --arg p "$kubeconfig_path" '.handoff | .kubeconfig.path = $p')"
if command -v yq >/dev/null 2>&1; then
  printf '%s' "$handoff_json" | yq -P '.' >"${handoff_path}.tmp"
else
  printf '%s\n' "$handoff_json" >"${handoff_path}.tmp"
fi
chmod 600 "${handoff_path}.tmp"
mv "${handoff_path}.tmp" "$handoff_path"
unset outputs

kube_context="$(printf '%s' "$handoff_json" | jq -r '.kubeconfig.context')"
iac_ns="$(printf '%s' "$handoff_json" | jq -r '.namespaces.iac')"
secret_name="$(printf '%s' "$handoff_json" | jq -r '.objectStore.credentialsSecretRef.name')"
ca_name="$(printf '%s' "$handoff_json" | jq -r '.objectStore.caBundleRef.name')"
auth_plugin="$(printf '%s' "$handoff_json" | jq -r '.kubeconfig.authPlugin')"
sc_name="$(printf '%s' "$handoff_json" | jq -r '.defaultStorageClass.name')"
printf 'wrote %s\nwrote %s\n' "$kubeconfig_path" "$handoff_path"

# The kubeconfig runs an exec auth helper. Name the missing one before kubectl fails with a vague error.
case "$auth_plugin" in
  kubelogin) auth_bin="kubelogin" ;;
  gke-gcloud-auth-plugin) auth_bin="gke-gcloud-auth-plugin" ;;
  aws-eks-get-token) auth_bin="aws" ;;
  *) auth_bin="" ;;
esac
if [ -n "$auth_bin" ] && ! command -v "$auth_bin" >/dev/null 2>&1; then
  fail "auth plugin '${auth_plugin}' needs '${auth_bin}' on PATH (kubelogin also needs an active 'az login')"
fi

if [ "$verify" -eq 1 ]; then
  k() { kubectl --kubeconfig "$kubeconfig_path" --context "$kube_context" "$@"; }
  failures=0
  pass() { printf 'PASS  %s\n' "$1"; }
  bad() { printf 'FAIL  %s\n' "$1" >&2; failures=$((failures + 1)); }

  # 1. server >= 1.37 and certificates.k8s.io serves the two resources.
  minor="$(k version -o json 2>/dev/null | jq -r '.serverVersion.minor // empty' | tr -dc '0-9')"
  major="$(k version -o json 2>/dev/null | jq -r '.serverVersion.major // empty' | tr -dc '0-9')"
  if [ "${major:-0}" -gt 1 ] || { [ "${major:-0}" -eq 1 ] && [ "${minor:-0}" -ge 37 ]; }; then
    pass "server version >= 1.37"
  else
    bad "server version >= 1.37 (got ${major:-?}.${minor:-?})"
  fi
  cert_ok=0
  for v in v1 v1beta1; do
    res="$(k get --raw "/apis/certificates.k8s.io/${v}" 2>/dev/null | jq -r '.resources[].name' 2>/dev/null || true)"
    if grep -qx 'podcertificaterequests' <<<"$res" && grep -qx 'clustertrustbundles' <<<"$res"; then
      cert_ok=1
      break
    fi
  done
  if [ "$cert_ok" -eq 1 ]; then pass "certificates.k8s.io serves podcertificaterequests and clustertrustbundles"; else bad "certificates.k8s.io missing podcertificaterequests/clustertrustbundles"; fi

  # 2. every node: proxy-arp annotation set and no node-prep taint.
  # AKS has no startup taint (see iac/README.md known gaps), so a new node can be Ready before node-prep has
  # run. Poll up to 2 minutes for the annotation instead of failing on that race.
  nodes="$(k get nodes -o json)" || fail "cannot list nodes"
  for _ in $(seq 1 24); do
    pending="$(printf '%s' "$nodes" | jq '[.items[] | select(.metadata.annotations["kubeclaw.ai/proxy-arp"] != "1")] | length')"
    [ "$pending" -eq 0 ] && break
    sleep 5
    nodes="$(k get nodes -o json)" || fail "cannot list nodes"
  done
  total="$(printf '%s' "$nodes" | jq '.items | length')"
  unannotated="$(printf '%s' "$nodes" | jq '[.items[] | select(.metadata.annotations["kubeclaw.ai/proxy-arp"] != "1")] | length')"
  tainted="$(printf '%s' "$nodes" | jq '[.items[] | select(any(.spec.taints[]?; .key == "startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep"))] | length')"
  if [ "$total" -gt 0 ] && [ "$unannotated" -eq 0 ]; then pass "all ${total} nodes have kubeclaw.ai/proxy-arp=1"; else bad "${unannotated}/${total} nodes lack kubeclaw.ai/proxy-arp=1"; fi
  if [ "$tainted" -eq 0 ]; then pass "no node carries the startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep taint"; else bad "${tainted} nodes still carry the node-prep taint"; fi

  # 3. exactly one default StorageClass, and it is the class the handoff reports.
  default_names="$(k get storageclass -o json | jq -r '[.items[] | select(.metadata.annotations["storageclass.kubernetes.io/is-default-class"] == "true") | .metadata.name] | join(",")')"
  if [ "$default_names" = "$sc_name" ]; then pass "exactly one default StorageClass, ${sc_name}"; else bad "default StorageClass is '${default_names}', want exactly '${sc_name}'"; fi

  # 4. CNI negative-egress probe in a throwaway namespace.
  if [ "$skip_cni" -eq 1 ]; then
    printf 'SKIP  CNI negative-egress probe\n'
  else
    probe_ns="kubeclaw-iac-probe-$(date +%s)-$$"
    cleanup_probe() { k delete namespace "$probe_ns" --wait=false >/dev/null 2>&1 || true; }
    trap cleanup_probe EXIT
    k create namespace "$probe_ns" >/dev/null
    api_ip="$(k get svc kubernetes -n default -o jsonpath='{.spec.clusterIP}')"
    api_port="$(k get svc kubernetes -n default -o jsonpath='{.spec.ports[0].port}')"
    run_probe() {
      k run "$1" -n "$probe_ns" --image "$busybox_image" --restart=Never --rm -i --quiet \
        --command -- nc -z -w 5 "$api_ip" "$api_port" >/dev/null 2>&1
    }
    if run_probe probe-control; then
      k apply -n "$probe_ns" -f - >/dev/null <<POLICY
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-egress
spec:
  podSelector: {}
  policyTypes: [Egress]
POLICY
      sleep 5
      if run_probe probe-denied; then bad "NetworkPolicy not enforced (denied pod reached API ClusterIP)"; else pass "NetworkPolicy enforced (negative egress probe)"; fi
    else
      bad "CNI probe control pod could not reach the API ClusterIP"
    fi
  fi

  # 5. object-store Secret and CA ConfigMap exist (no values read).
  if k get secret "$secret_name" -n "$iac_ns" -o name >/dev/null 2>&1; then pass "Secret ${iac_ns}/${secret_name} exists"; else bad "Secret ${iac_ns}/${secret_name} missing"; fi
  if k get configmap "$ca_name" -n "$iac_ns" -o name >/dev/null 2>&1; then pass "ConfigMap ${iac_ns}/${ca_name} exists"; else bad "ConfigMap ${iac_ns}/${ca_name} missing"; fi

  if [ "$failures" -gt 0 ]; then fail "${failures} verify check(s) failed"; fi
  printf 'verify: all checks passed\n'
fi

printf '\nNext (Agent Substrate must be installed first, see HANDOFF-CONTRACT section 1):\n'
printf '  KUBECONFIG=%s kubeclaw deploy --context %s --dry-run -f kubeclaw.yaml\n' "$kubeconfig_path" "$kube_context"
printf '  KUBECONFIG=%s kubeclaw deploy --context %s -f kubeclaw.yaml\n' "$kubeconfig_path" "$kube_context"
