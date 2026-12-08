#!/usr/bin/env bash
# Validates the cluster baseline on a local kind cluster (no cloud, no spend).
#   kind-validate.sh apply     kind-up, pulumi up (stack local-small), wait, handoff.sh verify, evidence
#   kind-validate.sh destroy   pulumi destroy, post-destroy evidence, then kind-down
# Evidence lands in iac/evidence/local-small/<date>/. State: file:// backend, passphrase secrets.
# The stack holds only fake local credentials, so a default passphrase is used unless
# PULUMI_CONFIG_PASSPHRASE is set. Never use this passphrase for a real stack.
set -euo pipefail

fail() { printf 'kind-validate: %s\n' "$*" >&2; exit 1; }

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
pulumi_dir="${script_dir}/../pulumi"
cluster="${KIND_CLUSTER:-kubeclaw-iac-local}"
stack="local-small"
state_dir="${KUBECLAW_IAC_STATE:-${HOME}/.kubeclaw-iac-local}"
kubeconfig="${HOME}/.kubeclaw/kind/${cluster}.kubeconfig"
ctx="kind-${cluster}"
date_dir="${EVIDENCE_DATE:-$(date +%F)}"
evidence="${script_dir}/../evidence/${stack}/${date_dir}"
export PULUMI_CONFIG_PASSPHRASE="${PULUMI_CONFIG_PASSPHRASE:-kubeclaw-local-kind-only}"
export PULUMI_BACKEND_URL="file://${state_dir}"
export PULUMI_SKIP_UPDATE_CHECK=true
export PATH="${PATH}:${HOME}/.local/bin"
export KIND_BIN="${KIND_BIN:-kind}"

for tool in pulumi kubectl jq docker npm; do command -v "$tool" >/dev/null 2>&1 || fail "missing tool: $tool"; done
k() { kubectl --kubeconfig "$kubeconfig" --context "$ctx" "$@"; }
pu() { (cd "$pulumi_dir" && pulumi "$@"); }

# Node-level facts. Sysctl is read the way KubeClaw's kind inspector does: docker exec on the node.
snapshot() {
  local dir="$1"
  mkdir -p "$dir"
  k get nodes -o json | jq '[.items[] | {name: .metadata.name, proxyArpAnnotation: .metadata.annotations["kubeclaw.ai/proxy-arp"], taints: (.spec.taints // [])}]' >"${dir}/nodes.json"
  : >"${dir}/sysctl.txt"
  for n in $("$KIND_BIN" get nodes --name "$cluster" 2>/dev/null || true); do
    printf '%s net.ipv4.conf.all.proxy_arp=%s\n' "$n" "$(docker exec "$n" cat /proc/sys/net/ipv4/conf/all/proxy_arp)" >>"${dir}/sysctl.txt"
  done
  k get storageclass -o json | jq '[.items[] | {name: .metadata.name, provisioner, default: (.metadata.annotations["storageclass.kubernetes.io/is-default-class"] // "false")}]' >"${dir}/storageclasses.json"
  # Names only: never read Secret values into evidence.
  k get secret,configmap,daemonset,serviceaccount -n kubeclaw-iac-system -o name >"${dir}/iac-namespace-objects.txt" 2>&1 || true
  k get clusterrole,clusterrolebinding,namespace -o name 2>/dev/null | grep -E 'kubeclaw' >"${dir}/cluster-scoped-objects.txt" || true
}

apply() {
  [ -d "${pulumi_dir}/node_modules" ] || (cd "$pulumi_dir" && npm ci)
  (cd "$pulumi_dir" && npm run build >/dev/null)
  existing="$("$KIND_BIN" get clusters 2>/dev/null || true)"
  case "$(printf '\n%s\n' "$existing")" in
    *"
${cluster}
"*) ;;
    *) "${script_dir}/kind-up.sh" --name "$cluster" --kubeconfig "$kubeconfig" ;;
  esac
  mkdir -p "$state_dir"
  pu login >/dev/null
  pu stack select "$stack" >/dev/null 2>&1 || pu stack init "$stack" --secrets-provider=passphrase >/dev/null
  sed "s#/ABSOLUTE/PATH/TO#${HOME}#" "${pulumi_dir}/Pulumi.local-small.yaml.example" >"${pulumi_dir}/Pulumi.${stack}.yaml"
  pu up --stack "$stack" --yes --skip-preview

  # node-prep reasserts every 30s; wait until every node is annotated and untainted (first image pull is slow).
  printf 'waiting for node-prep to converge on all nodes (up to 10m)\n'
  for _ in $(seq 1 120); do
    bad="$(k get nodes -o json | jq '[.items[] | select(.metadata.annotations["kubeclaw.ai/proxy-arp"] != "1" or any(.spec.taints[]?; .key == "startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep"))] | length')"
    [ "$bad" -eq 0 ] && break
    sleep 5
  done
  [ "$bad" -eq 0 ] || fail "node-prep did not converge within 10m"

  mkdir -p "$evidence"
  snapshot "${evidence}/applied"
  # handoff.sh exits 1 when any check fails (the CNI probe fails on kindnet); keep the output either way.
  rc=0
  "${script_dir}/handoff.sh" "$stack" --out-dir "${state_dir}/handoff" >"${evidence}/handoff-verify.txt" 2>&1 || rc=$?
  printf 'handoff.sh exit code: %s\n' "$rc" >>"${evidence}/handoff-verify.txt"
  cat "${evidence}/handoff-verify.txt"
  pu stack output --stack "$stack" --json | jq 'del(.kubeconfig)' >"${evidence}/stack-outputs.json"
  printf 'evidence: %s\n' "$evidence"
}

destroy() {
  pu destroy --stack "$stack" --yes --skip-preview
  mkdir -p "$evidence"
  snapshot "${evidence}/after-destroy"
  printf 'cluster-scoped kubeclaw objects after destroy: %s\n' "$(wc -l <"${evidence}/after-destroy/cluster-scoped-objects.txt" | tr -d ' ')"
  pu stack rm "$stack" --yes >/dev/null
  rm -f "${pulumi_dir}/Pulumi.${stack}.yaml"
  "${script_dir}/kind-down.sh" "$cluster"
}

case "${1:-}" in
  apply) apply ;;
  destroy) destroy ;;
  *) printf 'Usage: kind-validate.sh apply|destroy\n' >&2; exit 1 ;;
esac
