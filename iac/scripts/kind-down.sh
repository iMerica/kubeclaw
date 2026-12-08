#!/usr/bin/env bash
# Deletes the local kind cluster created by kind-up.sh and its kubeconfig.
set -euo pipefail

name="${1:-kubeclaw-iac-local}"
kind_bin="${KIND_BIN:-kind}"
case "$name" in *[!a-z0-9-]*) printf 'kind-down: invalid cluster name\n' >&2; exit 1 ;; esac

"$kind_bin" delete cluster --name "$name"
rm -f "${HOME}/.kubeclaw/kind/${name}.kubeconfig"
