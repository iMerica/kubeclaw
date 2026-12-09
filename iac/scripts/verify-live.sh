#!/usr/bin/env bash
# Live smoke for a provisioned cluster: handoff, kubeclaw deploy of a minimal workload,
# status/health, suspend/resume, egress-deny, then uninstall. Evidence goes to
# iac/evidence/<stack>/<UTC date>/. Stops before anything that needs ADR-020 (live LLM calls).
# Run only after Agent Substrate is installed (HANDOFF-CONTRACT section 1, upstream ask U2).
# Never prints secrets; the kubeconfig is only passed by path.
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: verify-live.sh <stack> [options]

  --pulumi-dir DIR   Pulumi project directory (default: <repo>/iac/pulumi)
  --out-dir DIR      Handoff directory (default: ~/.kubeclaw/clusters)
  --evidence-dir DIR Evidence root (default: <repo>/iac/evidence)
  -h, --help         Show this help

Required env for the suspend/resume step (the kubeclaw CLI has no suspend command):
  ACTOR       Agent Substrate actor name of the deployed workload
  ATESPACE    Agent Substrate atespace of the workload
Optional env:
  ATE_BIN     Agent Substrate CLI (default: ate)
  KUBECLAW_BIN kubeclaw CLI (default: kubeclaw)
  EGRESS_DENY_HOST  Host that must be denied (default: denied.example.invalid)
USAGE
}

fail() { printf 'verify-live: %s\n' "$*" >&2; exit 1; }

stack=""
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
pulumi_dir="${script_dir}/../pulumi"
out_dir="${HOME}/.kubeclaw/clusters"
evidence_root="${script_dir}/../evidence"
ate_bin="${ATE_BIN:-ate}"
kubeclaw_bin="${KUBECLAW_BIN:-kubeclaw}"
deny_host="${EGRESS_DENY_HOST:-denied.example.invalid}"

while [ $# -gt 0 ]; do
  case "$1" in
    --pulumi-dir) [ $# -ge 2 ] || fail "--pulumi-dir needs a value"; pulumi_dir="$2"; shift 2 ;;
    --out-dir) [ $# -ge 2 ] || fail "--out-dir needs a value"; out_dir="$2"; shift 2 ;;
    --evidence-dir) [ $# -ge 2 ] || fail "--evidence-dir needs a value"; evidence_root="$2"; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    -*) usage >&2; fail "unknown option: $1" ;;
    *) [ -z "$stack" ] || fail "only one stack allowed"; stack="$1"; shift ;;
  esac
done
[ -n "$stack" ] || { usage >&2; fail "stack is required"; }
case "$stack" in *[!A-Za-z0-9._-]*) fail "invalid stack name" ;; esac
[ -n "${ACTOR:-}" ] && [ -n "${ATESPACE:-}" ] || fail "ACTOR and ATESPACE must be set (needed for suspend/resume)"
for tool in "$kubeclaw_bin" "$ate_bin"; do
  command -v "$tool" >/dev/null 2>&1 || fail "missing required tool: $tool"
done

utc_date="$(date -u +%Y-%m-%d)"
evidence="${evidence_root}/${stack}/${utc_date}"
mkdir -p "$evidence"
evidence="$(cd "$evidence" && pwd)"
kubeconfig_path="${out_dir/#\~/$HOME}/${stack}.kubeconfig"
handoff_path="${out_dir/#\~/$HOME}/${stack}.yaml"
workload="${evidence}/workload.yaml"

cat >"$workload" <<'YAML'
apiVersion: kubeclaw.ai/v1alpha1
kind: KubeClawWorkload
metadata:
  name: iac-smoke
  namespace: kubeclaw
spec:
  runtime:
    target: kubernetes
  model:
    provider: anthropic
    model: claude-sonnet
  isolation:
    level: sandboxed
  persistence:
    enabled: true
    size: 5Gi
    retention: delete
  network:
    default: deny
  tools:
    shell: true
    browser: false
    git: false
  scale:
    minReady: 1
    maxSessions: 2
    idleSuspend: false
YAML

n=0
deployed=0
# step <name> <command...>: runs the command, saves stdout+stderr to the evidence dir.
step() {
  n=$((n + 1))
  local name log
  name="$1"; shift
  log="$(printf '%s/%02d-%s.log' "$evidence" "$n" "$name")"
  printf '[%02d] %s\n' "$n" "$name"
  {
    printf '$ %s\n' "$*"
    date -u +%Y-%m-%dT%H:%M:%SZ
  } >"$log"
  if "$@" >>"$log" 2>&1; then
    printf '     ok (%s)\n' "$log"
  else
    printf '     FAILED (%s)\n' "$log" >&2
    return 1
  fi
}

# expect_verdict_deny <name> <command...>: the command's output must start with the deny verdict.
expect_verdict_deny() {
  step "$@" || return 1
  local log
  log="$(printf '%s/%02d-%s.log' "$evidence" "$n" "$1")"
  if grep -q '^deny ' "$log"; then
    printf '     verdict: deny\n'
  else
    printf '     FAILED: egress to the unlisted host was not denied (%s)\n' "$log" >&2
    return 1
  fi
}

cleanup() {
  rc=$?
  if [ "$deployed" -eq 1 ]; then
    KUBECONFIG="$kubeconfig_path" step uninstall-on-exit "$kubeclaw_bin" uninstall || true
  fi
  printf 'evidence: %s (exit %s)\n' "$evidence" "$rc"
}
trap cleanup EXIT

export KUBECONFIG="$kubeconfig_path"
kc=("$kubeclaw_bin")
step handoff "${script_dir}/handoff.sh" "$stack" --pulumi-dir "$pulumi_dir" --out-dir "$out_dir"
cp "$handoff_path" "${evidence}/handoff.yaml"
context="$(grep -E '^\s*context:' "$handoff_path" | head -1 | awk '{print $2}' | tr -d '"')"
[ -n "$context" ] || fail "cannot read kubeconfig context from ${handoff_path}"
kc+=(--context "$context")
# Evidence only: handoff.sh already asserts the sole default StorageClass is the handoff's (gp3, standard-rwo or managed-csi).
step storage-classes kubectl --context "$context" get storageclass

step deploy-dry-run "${kc[@]}" deploy --dry-run -f "$workload"
deployed=1
step deploy "${kc[@]}" deploy -f "$workload"
step status "${kc[@]}" status --deployed -f "$workload"
step doctor-deployed "${kc[@]}" doctor --deployed -f "$workload"
step suspend "$ate_bin" suspend actor "$ACTOR" -a "$ATESPACE" --mode=sync
step resume "$ate_bin" resume actor "$ACTOR" -a "$ATESPACE"
step status-after-resume "${kc[@]}" status --deployed -f "$workload"
expect_verdict_deny egress-deny "${kc[@]}" policy check "$deny_host" -f "$workload"
# Stop here: live LLM calls need ADR-020 (per-boot gateway tokens).
deployed=0
step uninstall "${kc[@]}" uninstall
printf 'verify-live: all steps passed\n'
