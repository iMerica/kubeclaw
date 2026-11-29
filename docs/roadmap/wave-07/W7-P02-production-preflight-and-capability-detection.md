---
id: "W7-P02"
wave: 7
title: "Production preflight and capability detection"
status: "complete"
priority: "critical"
dependencies:
  - "W7-P01"
  - "W4-P10"
agent:
  tier: "reasoning"
  role: "preflight-agent"
parallel_group: "installer"
ownership:
  read:
    - "internal/install/preflight/**"
  write:
    - "internal/install/preflight/**"
acceptance:
  - "Missing required isolation/policy produces hard failure."
  - "Preflight is read-only."
verification:
  - "go test ./internal/install/preflight/..."
deliverables:
  - "internal/install/preflight/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W7-P02 Production preflight and capability detection

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production preflight and capability detection.

## Tasks

1. Detect cluster version, architecture, CNI, gVisor/runtime support, storage, Gateway/API requirements and privileged install needs.
2. Classify remediable versus blocking failures.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Missing required isolation/policy produces hard failure.
- [x] Preflight is read-only.

## Verification

```bash
go test ./internal/install/preflight/...
```

## Handoff

Before requesting review, append:

- changed files
- exact upstream versions/commits used
- commands run and results
- decisions made
- unresolved risks
- follow-up phase IDs

Set front matter `status: review`. The orchestrator, not the implementation subagent, marks the phase `complete`.

### Handoff (2026-11-28)

- **Changed files**:
  - `internal/install/preflight/types.go`
  - `internal/install/preflight/probe.go`
  - `internal/install/preflight/kube_probe.go`
  - `internal/install/preflight/checker.go`
  - `internal/install/preflight/preflight_test.go`
- **Repository drift recorded**:
  - `internal/install/` did not exist (greenfield). `internal/backend/kubernetes/bootstrap/` (W4-P01) handles post-install/runtime preflight with active CNI probes; `internal/install/preflight/` provides the strictly read-only fresh-cluster installer preflight.
- **Exact upstream versions/commits used**:
  - Existing `go.mod` `k8s.io/api`, `k8s.io/apimachinery`, `k8s.io/client-go` (no new dependencies).
- **Commands run and results**:
  - `go test -race -count=1 -v ./internal/install/preflight/...` -> PASS (8/8 tests).
- **Decisions made**:
  - Read-only enforcement: uses only `get`/`list` + `SelfSubjectAccessReview` (`create` on `selfsubjectaccessreviews` only); verified by `TestHealthyClusterPassesAndIsReadOnly`.
  - Fail-closed blocking checks: K8s `< 1.34`, unsupported node OS/arch (non-linux or non-`amd64`/`arm64`), missing `certificates.k8s.io/v1beta1` (`PodCertificateRequest`/`ClusterTrustBundle`), missing `networking.k8s.io/v1` `NetworkPolicy` or non-enforcing/unknown CNI, missing gVisor (`RuntimeClass` `gvisor`/`runsc` and `ate.dev/v1` `SandboxConfig` both absent), and missing `Gateway` API when `RequireGatewayAPI=true`.
  - Remediable classification: missing default `StorageClass`, missing privileged install RBAC (`SelfSubjectAccessReview` denied), and 0 Ready nodes.
- **Unresolved risks**:
  - Read-only CNI detection inspects `kube-system` DaemonSets; custom CNI namespaces or managed CNIs without a recognized DaemonSet name will fail closed until live active CNI probe (W4-P01) runs.
- **Follow-up phase IDs**: `W7-P03`, `W7-P08`.

### Orchestrator acceptance (2026-11-28)

- **Review verdict**: PASS (independent blocking-only review, ADR-017; 0 blocking, 1 non-blocking).
- **Carry-items** (logged in `docs/roadmap/evidence/W3-W4-backlog.md`):
  - `Checker.Run` evaluates `c.opts.now()` before `if c == nil` guard (nil `*Checker` receiver panic).
- **Status**: marked `complete`.
