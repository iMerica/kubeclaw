#!/usr/bin/env bash
# Creates a local kind cluster (K8s v1.37.0) for validating the IaC baseline at zero cost.
# Mirrors the repo's proven kind setup (docs/roadmap/COMPATIBILITY.md): kind v0.33.0,
# kindest/node:v1.37.0 by digest, certificates.k8s.io/v1beta1 + ClusterTrustBundle gates.
# The worker node is pre-tainted startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep=pending:NoSchedule so the node-prep
# DaemonSet has to remove it, exactly like a cloud node pool's startup taint.
# Writes a dedicated kubeconfig; never touches ~/.kube/config.
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: kind-up.sh [options]

  --name NAME         kind cluster name (default: kubeclaw-iac-local)
  --kubeconfig PATH   kubeconfig output path (default: ~/.kubeclaw/kind/<name>.kubeconfig)
  -h, --help          Show this help

Env: KIND_BIN (default: kind), KIND_NODE_IMAGE (default: pinned v1.37.0 digest).
Delete with kind-down.sh.
USAGE
}

fail() { printf 'kind-up: %s\n' "$*" >&2; exit 1; }

name="kubeclaw-iac-local"
kubeconfig=""
kind_bin="${KIND_BIN:-kind}"
node_image="${KIND_NODE_IMAGE:-kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5}"

while [ $# -gt 0 ]; do
  case "$1" in
    --name) [ $# -ge 2 ] || fail "--name needs a value"; name="$2"; shift 2 ;;
    --kubeconfig) [ $# -ge 2 ] || fail "--kubeconfig needs a value"; kubeconfig="$2"; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; fail "unknown option: $1" ;;
  esac
done
case "$name" in *[!a-z0-9-]*) fail "invalid cluster name (lowercase letters, digits, dashes)" ;; esac
[ -n "$kubeconfig" ] || kubeconfig="${HOME}/.kubeclaw/kind/${name}.kubeconfig"

command -v "$kind_bin" >/dev/null 2>&1 || fail "kind not found (need v0.33.0); set KIND_BIN"
command -v docker >/dev/null 2>&1 || fail "docker not found"
docker info >/dev/null 2>&1 || fail "docker daemon is not running"
kind_version="$("$kind_bin" version)"
case "$kind_version" in *v0.33.*) ;; *) printf 'kind-up: warning: expected kind v0.33.x, got %s\n' "$kind_version" >&2 ;; esac
existing="$("$kind_bin" get clusters 2>/dev/null || true)"
case "$(printf '\n%s\n' "$existing")" in *"
${name}
"*) fail "kind cluster ${name} already exists" ;; esac

# Native container architecture: emulated amd64 on Apple Silicon breaks systemd in the node image.
case "$(uname -m)" in
  arm64 | aarch64) export DOCKER_DEFAULT_PLATFORM="linux/arm64" ;;
  x86_64 | amd64) export DOCKER_DEFAULT_PLATFORM="linux/amd64" ;;
esac

umask 077
mkdir -p "$(dirname "$kubeconfig")"
config_file="$(mktemp "${TMPDIR:-/tmp}/kind-config.XXXXXX")"
trap 'rm -f "$config_file"' EXIT

cat >"$config_file" <<'KINDCFG'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
featureGates:
  ClusterTrustBundle: true
  ClusterTrustBundleProjection: true
  PodCertificateRequest: true
runtimeConfig:
  certificates.k8s.io/v1beta1: "true"
nodes:
  - role: control-plane
  - role: worker
    kubeadmConfigPatches:
      - |
        kind: JoinConfiguration
        nodeRegistration:
          taints:
            - key: startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep
              value: pending
              effect: NoSchedule
KINDCFG

printf 'kind-up: creating cluster %s (%s)\n' "$name" "$node_image"
"$kind_bin" create cluster --name "$name" --image "$node_image" --config "$config_file" \
  --kubeconfig "$kubeconfig" --wait 180s
chmod 600 "$kubeconfig"

printf '\nkubeconfig: %s\ncontext:    kind-%s\n' "$kubeconfig" "$name"
kubectl --kubeconfig "$kubeconfig" --context "kind-${name}" get nodes -o wide
