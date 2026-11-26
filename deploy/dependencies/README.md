# KubeClaw Production Dependencies

Pinned dependency manifest and Kubernetes manifests for the production Agent Substrate + gVisor stack (`docs/roadmap/COMPATIBILITY.md`).

## Contents

- `compatibility-manifest.yaml` — Machine-readable pinned versions and immutable `@sha256:` digests for OpenClaw (`2026.6.10`), Agent Substrate (`v1.0.1`), gVisor (`release-20261102.0`, `systrap`), Agentgateway (`v1.7.0`), Chromium (`159.0.8154.13`), and CNI reference (`kindnetd v20260820-69b56db7`).
- `substrate/namespace.yaml` — `ate-system` control-plane namespace.
- `substrate/sandboxconfig-gvisor.yaml` — Cluster-scoped `ate.dev/v1` `SandboxConfig` (`gvisor-default`) pinning `release-20261102.0` `gvisor.tar.zstd` SHA-256 digests for `arm64` and `amd64`.
- `substrate/ate-controller.yaml` — Pinned `ate-controller` (`v1.0.1`) with `--dns-egress-policy=enforce-in-atunnel`.
- `substrate/atenet-egress.yaml` — Pinned `atenet-egress` (`envoy-dataplane` + `atenet` `v1.0.1`) configured with `dns_lookup_family: V4_ONLY` by default for IPv4-only clusters (`ADR-008` / `C-06`). Only switch to `ALL` when dual-stack IPv6 egress is verified.
- `substrate/k8s-credential-provider.yaml` — Pinned `k8s-credential-provider` (`kubernetes-secrets` `v1.0.1`) with default-deny `policies: []`.
- `substrate/workerpool-gvisor.yaml` — Pinned `ate.dev/v1` `WorkerPool` (`ateworker-gvisor:v1.0.1`).

## Security Requirements

1. **Fail-closed preflight**: Cluster must expose `certificates.k8s.io/v1beta1` (`PodCertificateRequest`, `ClusterTrustBundle`, `ClusterTrustBundleProjection`), node `net.ipv4.conf.all.proxy_arp=1`, and live CNI `NetworkPolicy` enforcement verified by active negative probe (`NT-01`, `C-06`).
2. **Privileged install consent**: Installing `atelet` DaemonSet and `ateworker-gvisor` WorkerPool requires explicit `AllowPrivilegedInstall: true` operator consent in `bootstrap.BootstrapOptions`.
3. **Zero mutable tags**: All workload and dataplane images are pinned by immutable `@sha256:` digests (`C-10`).
