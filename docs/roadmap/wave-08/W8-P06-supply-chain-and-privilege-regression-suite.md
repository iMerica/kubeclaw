---
id: "W8-P06"
wave: 8
title: "Supply-chain and privilege regression suite"
status: "complete"
priority: "critical"
dependencies:
  - "W7-P05"
  - "W8-P01"
agent:
  tier: "economical"
  role: "security-ci-agent"
parallel_group: "security-regression"
ownership:
  read:
    - "test/security/supplychain/**"
    - "test/security/rbac/**"
    - ".github/workflows/**"
  write:
    - "test/security/supplychain/**"
    - "test/security/rbac/**"
acceptance:
  - "No required image uses mutable tag without digest."
  - "RBAC regression tests pass."
verification:
  - "go test ./test/security/..."
deliverables:
  - "test/security/supplychain/**"
  - "test/security/rbac/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W8-P06 Supply-chain and privilege regression suite

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Supply-chain and privilege regression suite.

## Tasks

1. Verify artifact signatures/checksums.
2. Scan images/manifests.
3. Test least-privilege RBAC assumptions.
4. Detect unpinned images/dependencies.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] No required image uses mutable tag without digest.
- [x] RBAC regression tests pass.

## Verification

```bash
go test ./test/security/...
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

- **Repository drift recorded**:
  - `test/security/supplychain/` and `test/security/rbac/` did not exist yet; created cleanly within W8-P06 ownership.
  - Observed informational `docker.io/kindest/kindnetd:v20260820-69b56db7` entry in `deploy/dependencies/compatibility-manifest.yaml` lacks a `@sha256:` digest (not a required installed component; logged for W8-P07/backlog).
- **Changed files**:
  - `test/security/supplychain/supplychain_test.go`
  - `test/security/rbac/rbac_test.go`
  - `docs/roadmap/wave-08/W8-P06-supply-chain-and-privilege-regression-suite.md`
- **Exact upstream versions/commits used**:
  - Validates pinned digests in `deploy/dependencies/compatibility-manifest.yaml` and `deploy/**`.
- **Commands run and results**:
  - `git diff --check` -> PASS
  - `go test -race -count=1 ./test/security/...` -> PASS (`test/security` 1.427s, `test/security/rbac` 1.113s, `test/security/supplychain` 1.376s)
- **Decisions made**:
  - Verified all required component images in `compatibility-manifest.yaml` and all Kubernetes manifests under `deploy/**` are pinned by `@sha256:<64hex>` with zero `:latest` tags and zero baseline security debt (`--no-sandbox`, `dangerouslyDisableDeviceAuth: true`, `changeme`).
  - Verified release checksum/cosign/SBOM plumbing (`release/verify.sh`, `.goreleaser.yaml`) and least-privilege RBAC across `config/rbac/` and `deploy/` plus CI workflow permissions.
- **Unresolved risks**:
  - Live container-image CVE scanning (e.g., Trivy/Grype) runs in CI rather than offline `go test`.
- **Follow-up phase IDs**: `W8-P07`, `W8-P08`.

### Orchestrator acceptance (2026-11-28)

- **Independent review**: PASS (0 blockers).
- **Carry-items** (logged in `docs/roadmap/evidence/W3-W4-backlog.md`): pin informational `kindnetd` entry by digest; wire live container-image CVE scanning in CI.
- **Status**: `complete`.
