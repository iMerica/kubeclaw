# Compatibility Matrix

This document publishes the exact tested component versions, digests, and environment support levels from [`docs/roadmap/COMPATIBILITY.md`](../roadmap/COMPATIBILITY.md) and [`docs/roadmap/evidence/W8-P08-scale-gate.md`](../roadmap/evidence/W8-P08-scale-gate.md).

KubeClaw never uses floating `latest` tags in released compatibility manifests. Every image, chart, and binary is pinned by version and digest.

## Pinned Components

| Component | Role | Version | Digest / Commit | Status |
|---|---|---|---|---|
| OpenClaw | Primary agent workload | `2026.6.10` | `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1` | `proven-smoke` |
| Docker Sandboxes (`sbx` + `sandboxd`) | Local microVM runtime & proxy | `v0.54.0` | Commit `4bec4a5ce093466e54b034146965b143d065dc09` | `proven-smoke` |
| Docker Sandboxes `shell` kit | Local base sandbox kit (Schema `v3`) | Schema `v3` | `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4` | `proven-smoke` |
| Agent Substrate control plane | Production actor lifecycle | `v1.0.1` | Tag commit `20778a6dbb01f13024642851bb592bf67c9fec05` | `proven-smoke` |
| Agent Substrate `ateworker-gvisor` | Production gVisor worker pod | `v1.0.1` | `ghcr.io/agent-substrate/substrate/ateworker-gvisor:v1.0.1@sha256:fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a` | `proven-smoke` |
| Agent Substrate `atenet-egress` | Production L4/L7 default-deny egress | `v1.0.1` | Envoy `sha256:6f59332e4e45da4b1600cf1f0c2104c595d875b661be86b4b8c5b16603ad8191`; `ext-proc` `sha256:ccfa3265be2f45d5ffa7d86ffbe32fa0976426eb1fe1bb28dffbce451c1ea5d7` | `proven-smoke` |
| Agent Substrate `k8s-credential-provider` | Production credential mediation | `v1.0.1` | `ghcr.io/agent-substrate/substrate/kubernetes-secrets:v1.0.1@sha256:46a2872c624c6e3af98984f1097d2205f012ea6c471516ac5189ceb3adef96e5` | `proven-smoke` |
| gVisor (`runsc`) | Production kernel sandbox (`systrap`) | `release-20261102.0` | Substrate bundle `sha256:f702ae92ad7a0c4134be34ca23f52966dbb696db0c0f5b8ec439210ab2cd7c6a` | `proven-smoke` |
| Agentgateway | Production model gateway | `v1.7.0` | Data plane `cr.agentgateway.dev/agentgateway:v1.7.0@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b`; controller `sha256:87c1363bf0cbc7fdb375866e592294114c8763097d2d0c9fc45fcb1fe00a4ab8` | `proven-spike` |
| Chromium headless-shell | Isolated brokered browser (no `--no-sandbox`) | `159.0.8154.13` | `chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9` | `proven-spike` |

## Supported and Tested Environments

| Environment | Tested Version | Status | Notes |
|---|---|---|---|
| macOS Apple Silicon (`darwin/arm64`) + Docker Desktop `4.100.0` + `sbx v0.54.0` | `darwin/arm64` | `proven-smoke` | Verified local workflow (`W3-P07`, `W5-P07`) with default-deny egress and mediated credentials. |
| `kind` (`v0.33.0`) + Kubernetes `v1.37.0` + Agent Substrate `v1.0.1` + gVisor `release-20261102.0` | `kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5` | `proven-smoke` | Verified smoke path (`W4-P10`, `W5-P07`). Known gaps: production browser not gated (ADR-019); per-boot random Gateway and model gateway tokens (ADR-020); config on snapshotted state mount without secrets (ADR-017.1). |
| GKE Standard / Autopilot + GKE Sandbox + Dataplane V2 | Target reference cluster | `pending-infra` | Planned production reference cluster; not yet validated live. |
| Linux CI host (Ubuntu 24.04+ with `/dev/kvm`) | Headless `sbx` | `pending` | Required for headless local-backend CI. |
| Concurrent session capacity (1 / 100 / 1,000 sessions) | In-process harness | `harness-only` (`pending-infra` live) | Harness verified in [`docs/benchmarks/sessions.md`](../benchmarks/sessions.md); live cluster numbers are not yet measured. |
| Docker Desktop Kubernetes | `v1.34.3` | `rejected` | Fails closed (missing `PodCertificateRequest`, `ClusterTrustBundle`, and `runsc`). |
