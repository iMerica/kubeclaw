---
id: "W2-P08"
wave: 2
title: "Shared control-plane integration gate"
status: "complete"
priority: "critical"
dependencies:
  - "W2-P01"
  - "W2-P02"
  - "W2-P03"
  - "W2-P04"
  - "W2-P05"
  - "W2-P06"
  - "W2-P07"
agent:
  tier: "reasoning"
  role: "integration-agent"
parallel_group: "shared-gate"
ownership:
  read:
    - "internal/**"
    - "cmd/controller/**"
    - "test/**"
    - "docs/roadmap/evidence/**"
  write:
    - "docs/roadmap/evidence/W2-P08-shared-core-gate.md"
acceptance:
  - "Shared core passes tests."
  - "No backend dependency leaks into public contract."
  - "Security review finds no blocker."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W2-P08-shared-core-gate.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W2-P08 Shared control-plane integration gate

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Shared control-plane integration gate.

## Tasks

1. Run unit and integration tests for shared core.
2. Review API freeze compliance.
3. Review RBAC and error handling before backend merges.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Shared core passes tests.
- [x] No backend dependency leaks into public contract.
- [x] Security review finds no blocker.

## Verification

```bash
go test ./...
```
```bash
git diff --check
```

## Handoff

### Changed files
- `docs/roadmap/evidence/W2-P08-shared-core-gate.md` — Shared control-plane integration gate report and independent security & RBAC review covering `W2-P01`..`W2-P08`, `C-01`..`C-03`, `ADR-006`, `NT-12`, API freeze proof, abstraction leak scan, and Wave 3/4 readiness checklists.
- `docs/roadmap/wave-02/W2-P08-shared-control-plane-integration-gate.md` — Status set to `review`, acceptance checklist checked, and handoff recorded.

### Exact upstream versions/commits used
- Repository `HEAD` (`platform-runtime-overhaul`): `45da008d0a9156ee2d07a50746c94654894e43eb` (roadmap baseline `3a6e417106b83ae4861f093bfdab6f9acd1203b7`; Wave 1 frozen per `W1-P10`; Wave 2 `W2-P01`..`W2-P07` complete).
- Go toolchain: `go 1.26.1` (`go.mod` unchanged: `k8s.io/api v0.35.3`, `k8s.io/apimachinery v0.35.3`, `k8s.io/client-go v0.35.3`, `gopkg.in/yaml.v3 v3.0.1`).

### Commands run and results
- `go test -race -count=1 ./...` — **PASS** (19/19 tested packages green with race detector enabled).
- `git diff --check` — **PASS** (exit 0, 0 bytes output).
- `git diff HEAD -- api/v1alpha1/ config/crd/ examples/ | wc -c` — **PASS** (`0` bytes; frozen `kubeclaw.ai/v1alpha1` contract untouched).
- Abstraction leak scan (`grep -rnEi` across `cmd/controller/`, `internal/controller/`, `internal/backend/`, `internal/compiler/`, `internal/capability/`, `internal/ownership/`, `internal/openclaw/`, `internal/conformance/`, `test/conformance/`, `config/rbac/`, `config/manager/`) — **PASS** (`0` matches in production Wave 2 code/manifests; test matches limited to negative assertions in `internal/capability/nt12_test.go` and a synthetic test-fake URL in `internal/conformance/fake_backend.go:818`).
- Shell execution check (`grep -rnE '(exec\.Command|sh -c|/bin/sh|/bin/bash)'` across Wave 2 packages) — **PASS** (`0` matches).

### Decisions made
- **Gate Verdict `PASS`**: Approved the Wave 2 shared control plane for Wave 3 (Local Docker Sandbox backend) and Wave 4 (Production Kubernetes + Agent Substrate + gVisor backend) implementation with `0` blocking findings.
- **Verified `W1-P10` §6 Follow-Up #1 Closure**: Confirmed `W2-P04` closed the `isolation.level: strict` vs `spec.model.gateway.unsafeAllowDirectEgress: true` gap in `internal/model` (`ValidateModelWithIsolation`), `internal/intent` (`Normalize`), and `internal/capability` (`ValidatePlanCapabilities`) without mutating frozen `api/v1alpha1/**`.

### Unresolved risks
- `internal/conformance/fake_backend.go:818` uses `-litellm` in a synthetic Kubernetes test endpoint string; non-blocking (internal to test fake), logged for cleanup to `-model-gateway` in Wave 4/5.
- Concrete Wave 3 and Wave 4 backend adapters must populate `backend.Capabilities` from live preflight probes (`VerifiedSandboxRuntime`, `CNIEnforced`, `SupportsSnapshots`, `SupportsStrictAPIKeyAuth`, `BrowserWithoutNoSandbox`).
- `config/manager/manager.yaml` uses versioned placeholder tag `ghcr.io/imerica/kubeclaw-controller:v0.1.0-dev` and must be pinned by `@sha256:` digest in Wave 7 (`W7-P04`, `C-10`).

### Follow-up phase IDs
- `W3-P01`..`W3-P09` (Wave 3: Local Docker Sandbox backend)
- `W4-P01`..`W4-P09` (Wave 4: Production Kubernetes + Agent Substrate + gVisor backend; note `W4-P03` closed as N/A per `ADR-007`)
- `W5-P06` (Cross-backend policy parity & negative security gate `NT-01`..`NT-14`)
- `W7-P04` (Controller image `@sha256:` digest pinning & `NT-13` manifest scan)
