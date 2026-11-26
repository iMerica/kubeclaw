---
id: "W4-P01"
wave: 4
title: "Production prerequisites and substrate bootstrap module"
status: "complete"
priority: "critical"
dependencies:
  - "W2-P08"
  - "W0-P12"
agent:
  tier: "economical"
  role: "k8s-platform-agent"
parallel_group: "prod-bootstrap"
ownership:
  read:
    - "internal/backend/kubernetes/bootstrap/**"
    - "deploy/dependencies/**"
  write:
    - "internal/backend/kubernetes/bootstrap/**"
    - "deploy/dependencies/**"
acceptance:
  - "Bootstrap is deterministic and version-pinned."
  - "Missing security prerequisite fails closed."
verification:
  - "go test ./internal/backend/kubernetes/bootstrap/..."
deliverables:
  - "internal/backend/kubernetes/bootstrap/**"
  - "deploy/dependencies/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P01 Production prerequisites and substrate bootstrap module

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production prerequisites and substrate bootstrap module.

## Tasks

1. Encode exact approved dependency versions from COMPATIBILITY.md.
2. Detect/install Agent Substrate and required cluster prerequisites.
3. Do not silently install privileged components without preflight/consent.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Bootstrap is deterministic and version-pinned.
- [x] Missing security prerequisite fails closed.

## Verification

```bash
go test ./internal/backend/kubernetes/bootstrap/...
```

## Handoff

- **Changed files**:
  - `internal/backend/kubernetes/bootstrap/versions.go`
  - `internal/backend/kubernetes/bootstrap/probe.go`
  - `internal/backend/kubernetes/bootstrap/kube_probe.go`
  - `internal/backend/kubernetes/bootstrap/preflight.go`
  - `internal/backend/kubernetes/bootstrap/planner.go`
  - `internal/backend/kubernetes/bootstrap/bootstrap_test.go`
  - `deploy/dependencies/compatibility-manifest.yaml`
  - `deploy/dependencies/README.md`
  - `deploy/dependencies/substrate/namespace.yaml`
  - `deploy/dependencies/substrate/sandboxconfig-gvisor.yaml`
  - `deploy/dependencies/substrate/ate-controller.yaml`
  - `deploy/dependencies/substrate/atenet-egress.yaml`
  - `deploy/dependencies/substrate/k8s-credential-provider.yaml`
  - `deploy/dependencies/substrate/workerpool-gvisor.yaml`
  - `docs/roadmap/wave-04/W4-P01-production-prerequisites-and-substrate-bootstrap-module.md`
- **Exact upstream versions/commits/digests used**:
  - OpenClaw: `2026.6.10` (`ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`)
  - Agent Substrate: `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`): `ateworker-gvisor` (`@sha256:fd0c6a46...`), `atecontroller` (`@sha256:b63519a8...`), `envoy-dataplane` (`@sha256:6f59332e...`), `atenet` (`@sha256:ccfa3265...`), `kubernetes-secrets` (`@sha256:46a2872c...`)
  - gVisor: `release-20261102.0` (`systrap`, `SandboxConfig` `gvisor-default`, `arm64` `gvisor.tar.zstd` `sha256:f702ae92...`, `amd64` `gvisor.tar.zstd` `sha256:a1439ffb...`, standalone `arm64` `gvisor.tar.bz2` `sha256:909c95f2...`)
  - Agentgateway: `v1.7.0` (`cr.agentgateway.dev/agentgateway:v1.7.0@sha256:60216aaf...`, `cr.agentgateway.dev/controller:v1.7.0@sha256:87c1363b...`, charts `agentgateway-standalone`, `agentgateway`, `agentgateway-crds`)
  - Chromium: `159.0.8154.13` (`chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9`)
  - CNI reference: `docker.io/kindest/kindnetd:v20260820-69b56db7`
- **Commands run and results**:
  - `go test -race -count=1 ./internal/backend/kubernetes/bootstrap/...`: PASS (all tests including `NT-01` negative scenarios, `KubeClusterProbe` discovery fakes, `AllowPrivilegedInstall` consent enforcement, deterministic `PlanDigest`, IPv4 `V4_ONLY` vs dual-stack `ALL`, and `deploy/dependencies/**` validation)
- **Decisions made**:
  - Modeled cluster discovery, node sysctl inspection, and live CNI negative probing behind pluggable interfaces (`ClusterProbe`, `NodeSysctlInspector`, `CNIEnforcerProbe`) with a real `client-go` discovery/resource implementation (`KubeClusterProbe`) that fails closed when active node/CNI inspectors are absent rather than inferring enforcement from `networking.k8s.io/v1` API presence.
  - Defaulted `atenet-egress` `egress_dns_cache` to `dns_lookup_family: V4_ONLY`, permitting `ALL` only when `DualStackIPv6Verified: true` is both requested and confirmed by the cluster probe.
  - Gated privileged installation planning (`atelet`, `ateworker-gvisor`) behind explicit `AllowPrivilegedInstall: true`.
  - Omitted unverified `@sha256:` digests for secondary `ate-system` components not yet pinned in `docs/roadmap/COMPATIBILITY.md` (carrying forward `C-10` tracking for `atelet`/`ate-api-server`/`podcertificate-controller`).
- **Unresolved risks**:
  - Live cluster integration against real `kind-substrate` or GKE Dataplane V2 + `certificates.k8s.io/v1beta1` nodes is deferred to `W4-P10` (only `client-go` fakes and unit stubs ran in this phase).
  - Secondary Substrate control-plane image digests (`atelet`, `ate-api-server`, `ate-idp-server`, `atenet-router`, `podcertificate-controller`, `postgres`, `rustfs`) remain to be pinned in `COMPATIBILITY.md` per `C-10`.
- **Follow-up phase IDs**:
  - `W4-P02`, `W4-P06`, `W4-P10`, `W7-P02`
