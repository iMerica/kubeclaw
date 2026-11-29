---
id: "W7-P03"
wave: 7
title: "Pinned dependency installer"
status: "complete"
priority: "critical"
dependencies:
  - "W7-P02"
  - "W0-P12"
agent:
  tier: "economical"
  role: "dependency-installer-agent"
parallel_group: "installer"
ownership:
  read:
    - "internal/install/dependencies/**"
    - "deploy/dependencies/**"
    - "docs/roadmap/COMPATIBILITY.md"
  write:
    - "internal/install/dependencies/**"
    - "deploy/dependencies/**"
acceptance:
  - "Repeated install converges safely."
  - "No runtime `latest` resolution exists."
verification:
  - "go test ./internal/install/dependencies/..."
deliverables:
  - "internal/install/dependencies/**"
  - "deploy/dependencies/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W7-P03 Pinned dependency installer

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Pinned dependency installer.

## Tasks

1. Install exact approved component versions from compatibility manifest.
2. Make operations idempotent.
3. Record ownership of installed dependencies.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Repeated install converges safely.
- [x] No runtime `latest` resolution exists.

## Verification

```bash
go test ./internal/install/dependencies/...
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
  - `internal/install/dependencies/manifest.go`
  - `internal/install/dependencies/installer.go`
  - `internal/install/dependencies/dependencies_test.go`
- **Repository drift recorded**:
  - `deploy/dependencies/compatibility-manifest.yaml` already existed (from `W4-P01`) with exact digest-pinned versions from `COMPATIBILITY.md`; `internal/install/dependencies/` was greenfield and consumes it directly.
- **Exact upstream versions/commits used**:
  - Consumes `deploy/dependencies/compatibility-manifest.yaml` (OpenClaw `2026.6.10`, Agent Substrate `v1.0.1`, gVisor `release-20261102.0`, Agentgateway `v1.7.0`, Chromium `159.0.8154.13`).
- **Commands run and results**:
  - `go test -race -count=1 -v ./internal/install/dependencies/...` -> PASS (4/4 top-level tests, 4 subtests).
- **Decisions made**:
  - Strict fail-closed manifest validation rejects `:latest`, `latest` version strings, missing `@sha256:<64-hex>` digests, and invalid gVisor SHA-256 hex checksums.
  - Ownership metadata (`app.kubernetes.io/managed-by=kubeclaw`, `kubeclaw.ai/install-owner=kubeclaw-installer`, version/digest annotations) stamped on every apply and persisted in `kubeclaw-system/kubeclaw-installed-dependencies` ConfigMap ledger.
  - Foreign-owned components fail closed (`ErrForeignOwnership`); repeated installs with unchanged manifest converge with 0 applies.
- **Unresolved risks**:
  - Partial failure mid-install does not persist earlier applied components until `Save` runs at the end of `Install` (re-running `Install` is idempotent, so it will converge cleanly).
- **Follow-up phase IDs**: `W7-P06`, `W7-P07`, `W7-P08`.

### Orchestrator acceptance (2026-11-28)

- **Review verdict**: PASS (independent blocking-only review, ADR-017; 0 blocking, 4 non-blocking).
- **Carry-items** (logged in `docs/roadmap/evidence/W3-W4-backlog.md`):
  - `validateDigestRef` should reject empty `parts[0]` (bare `@sha256:...`).
  - `Components()` hardcodes `atecontroller`/`arm64` map keys for top-level `Digest`.
  - `Install()` should fail closed on empty `existing.ManagedBy` in ledger.
  - Partial apply failure does not flush earlier applied records before returning.
- **Status**: marked `complete`.
