#!/usr/bin/env bash
set -euo pipefail

# Provision an isolated kind cluster with pinned gVisor (runsc + containerd-shim-runsc-v1)
# configured for systrap platform and RuntimeClass "gvisor".

CLUSTER_NAME="${CLUSTER_NAME:-w0-p05-gvisor}"
KUBE_CONTEXT="kind-${CLUSTER_NAME}"
KIND_BIN="${KIND_BIN:-kind}"
GVISOR_VERSION="${GVISOR_VERSION:-20261102.0}"
KIND_NODE_IMAGE="${KIND_NODE_IMAGE:-}"

HOST_ARCH="$(uname -m)"
case "${HOST_ARCH}" in
  arm64|aarch64)
    GVISOR_ARCH="aarch64"
    DOCKER_ARCH="linux/arm64"
    DEFAULT_NODE_IMAGE="kindest/node:v1.35.0@sha256:cf1d8a817f85226f8b256fca15fb0eebcb82ebc8598f496b9f9290f6cffb4688"
    EXPECTED_SHA512="574b5775b4417618f63c8506e6bb237e370df85722832a5d0c3831382155e55e59d4cfa993a1e9bbe1b1cf04346ffd48b20aaa879c6ed9a52c680f762fd19980"
    EXPECTED_SHA256="909c95f245a46000d3bb0d5285f07dde23597056e7c3a4aab758b218e95bdab0"
    ;;
  x86_64|amd64)
    GVISOR_ARCH="x86_64"
    DOCKER_ARCH="linux/amd64"
    DEFAULT_NODE_IMAGE="kindest/node:v1.35.0@sha256:986401fce0e567a9860075ba9df8c8459bd99a35f79024d8a682773fb40f0753"
    EXPECTED_SHA512=""
    EXPECTED_SHA256=""
    ;;
  *)
    echo "Unsupported architecture: ${HOST_ARCH}" >&2
    exit 1
    ;;
esac

NODE_IMAGE="${KIND_NODE_IMAGE:-${DEFAULT_NODE_IMAGE}}"
TARBALL_URL="https://storage.googleapis.com/gvisor/releases/release/${GVISOR_VERSION}/${GVISOR_ARCH}/gvisor.tar.bz2"
SHA512_URL="${TARBALL_URL}.sha512"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/w0-p05-gvisor.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "==> Creating kind cluster '${CLUSTER_NAME}' (${DOCKER_ARCH}, ${NODE_IMAGE})"
# Force native container architecture so Docker Desktop Rosetta does not crash systemd-executor.
DOCKER_DEFAULT_PLATFORM="${DOCKER_ARCH}" "${KIND_BIN}" create cluster \
  --name "${CLUSTER_NAME}" \
  --image "${NODE_IMAGE}" \
  --wait 120s

echo "==> Downloading pinned gVisor release ${GVISOR_VERSION} (${GVISOR_ARCH})"
curl -fsSL "${TARBALL_URL}" -o "${TMP_DIR}/gvisor.tar.bz2"
curl -fsSL "${SHA512_URL}" -o "${TMP_DIR}/gvisor.tar.bz2.sha512"

ACTUAL_SHA512="$(shasum -a 512 "${TMP_DIR}/gvisor.tar.bz2" | awk '{print $1}')"
REMOTE_SHA512="$(awk '{print $1}' "${TMP_DIR}/gvisor.tar.bz2.sha512")"
if [ "${ACTUAL_SHA512}" != "${REMOTE_SHA512}" ]; then
  echo "SHA512 mismatch: got ${ACTUAL_SHA512}, remote ${REMOTE_SHA512}" >&2
  exit 1
fi
if [ -n "${EXPECTED_SHA512}" ] && [ "${ACTUAL_SHA512}" != "${EXPECTED_SHA512}" ]; then
  echo "Pinned SHA512 mismatch: got ${ACTUAL_SHA512}, expected ${EXPECTED_SHA512}" >&2
  exit 1
fi
if [ -n "${EXPECTED_SHA256}" ]; then
  ACTUAL_SHA256="$(shasum -a 256 "${TMP_DIR}/gvisor.tar.bz2" | awk '{print $1}')"
  if [ "${ACTUAL_SHA256}" != "${EXPECTED_SHA256}" ]; then
    echo "Pinned SHA256 mismatch: got ${ACTUAL_SHA256}, expected ${EXPECTED_SHA256}" >&2
    exit 1
  fi
fi

mkdir -p "${TMP_DIR}/extract"
tar -xjf "${TMP_DIR}/gvisor.tar.bz2" -C "${TMP_DIR}/extract"

NODE_NAME="${CLUSTER_NAME}-control-plane"
echo "==> Installing runsc, containerd-shim-runsc-v1, and gvisor-bin into ${NODE_NAME}"
docker cp "${TMP_DIR}/extract/runsc" "${NODE_NAME}:/usr/local/bin/runsc"
docker cp "${TMP_DIR}/extract/containerd-shim-runsc-v1" "${NODE_NAME}:/usr/local/bin/containerd-shim-runsc-v1"
docker cp "${TMP_DIR}/extract/gvisor-bin" "${NODE_NAME}:/usr/local/bin/gvisor-bin"

docker exec "${NODE_NAME}" bash -c '
set -euo pipefail
chmod 755 /usr/local/bin/runsc /usr/local/bin/containerd-shim-runsc-v1 /usr/local/bin/gvisor-bin/*
cat <<EOF > /etc/containerd/runsc.toml
[runsc_config]
  platform = "systrap"
EOF
if ! grep -q "runtimes.runsc" /etc/containerd/config.toml; then
cat <<EOF >> /etc/containerd/config.toml

[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runsc]
  runtime_type = "io.containerd.runsc.v1"
  [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runsc.options]
    TypeUrl = "io.containerd.runsc.v1.options"
    ConfigPath = "/etc/containerd/runsc.toml"
EOF
fi
systemctl restart containerd
systemctl is-active containerd
/usr/local/bin/runsc --version
'

echo "==> Applying RuntimeClass 'gvisor'"
kubectl --context "${KUBE_CONTEXT}" apply -f "${SCRIPT_DIR}/runtimeclass-gvisor.yaml"
kubectl --context "${KUBE_CONTEXT}" get runtimeclass
kubectl --context "${KUBE_CONTEXT}" get nodes -o wide
