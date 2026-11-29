---
id: "W8-P01"
wave: 8
title: "CI matrix for local and production conformance"
status: "complete"
priority: "critical"
dependencies:
  - "W7-P08"
agent:
  tier: "economical"
  role: "ci-agent"
parallel_group: "test-infra"
ownership:
  read:
    - ".github/workflows/**"
    - "test/**"
  write:
    - ".github/workflows/ci.yaml"
    - ".github/workflows/ci-go.yaml"
    - "test/**"
acceptance:
  - "Required PR gates are deterministic."
  - "Expensive tests are scheduled but visible."
verification:
  - "git diff --check"
deliverables:
  - ".github/workflows/ci.yaml"
  - ".github/workflows/ci-go.yaml"
  - "test/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W8-P01 CI matrix for local and production conformance

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

CI matrix for local and production conformance.

## Tasks

1. Run shared conformance on local backend where CI supports it.
2. Run kind/controller tests on every PR.
3. Run scheduled/reference-cluster production E2E separately if cost or privileges require it.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Required PR gates are deterministic.
- [x] Expensive tests are scheduled but visible.

## Verification

```bash
git diff --check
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
  - `.github/workflows/ci.yaml` previously ran only `shellcheck` with no conformance or scheduled live E2E jobs.
  - `.github/workflows/ci-go.yaml` previously triggered only on `master` (omitting `platform-runtime-overhaul`) and lacked a conformance matrix and `kind`/controller PR job.
  - `test/` already contained `test/conformance`, `test/security`, and `test/e2e/{local,production,ux,install}` with live suites gated by `KUBECLAW_LIVE_SBX=1` and `KUBECLAW_LIVE_KIND=1`.
- **Changed files**:
  - `.github/workflows/ci-go.yaml`
  - `.github/workflows/ci.yaml`
  - `test/conformance/kind_crd_test.go`
  - `test/conformance/ci_workflow_test.go`
  - `docs/roadmap/wave-08/W8-P01-ci-matrix-for-local-and-production-conformance.md`
- **Pinned upstream versions/digests used**:
  - `sigs.k8s.io/kind@v0.33.0`
  - `kindest/node:v1.35.0@sha256:cf1d8a817f85226f8b256fca15fb0eebcb82ebc8598f496b9f9290f6cffb4688` (matching `COMPATIBILITY.md`)
- **Commands run and results**:
  - `git diff --check` -> PASS
  - `go test -race -count=1 ./test/conformance/... ./test/security/... ./internal/controller/...` -> PASS (`test/conformance` 1.196s, `test/security` 1.431s, `internal/controller` 1.438s)
- **Decisions made**:
  - Kept PR gates (`build`, `lint`, `test`, `conformance` matrix for `local`/`kubernetes`, `kind-controller`, `security`, `goreleaser-check`, `shellcheck`) strictly deterministic and offline/ephemeral-kind only.
  - Scheduled live `sbx` (`KUBECLAW_LIVE_SBX=1`) and live reference-cluster (`KUBECLAW_LIVE_KIND=1`) suites in `ci.yaml` (`0 6 * * *` + `workflow_dispatch`), failing closed when KVM/`sbx` or `KUBECLAW_REF_KUBECONFIG_B64` is absent and uploading logs as visible artifacts.
  - Enforced least-privilege `permissions: contents: read` on both workflows and validated workflow structure via `test/conformance/ci_workflow_test.go`.
- **Unresolved risks**:
  - Standard GitHub-hosted `ubuntu-latest` runners lack `/dev/kvm`; `live-local-conformance` requires configuring `vars.KUBECLAW_KVM_RUNNER` to a KVM-capable runner, and `live-production-conformance` requires `secrets.KUBECLAW_REF_KUBECONFIG_B64`. Both fail closed with explicit errors rather than silently passing.
- **Follow-up phase IDs**: `W8-P02` through `W8-P08`.

### Orchestrator acceptance (2026-11-28)

- **Independent review**: PASS (0 blockers).
- **Carry-items** (logged in `docs/roadmap/evidence/W3-W4-backlog.md`): `ci-go.yaml` `conformance` matrix runs `./test/conformance/...` and `./test/security/...` twice (once per target).
- **Status**: `complete`.
