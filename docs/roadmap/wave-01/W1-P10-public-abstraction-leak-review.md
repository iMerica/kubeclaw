---
id: "W1-P10"
wave: 1
title: "Public abstraction leak review"
status: "complete"
priority: "critical"
dependencies:
  - "W1-P02"
  - "W1-P03"
  - "W1-P04"
  - "W1-P05"
  - "W1-P06"
  - "W1-P07"
  - "W1-P08"
  - "W1-P09"
agent:
  tier: "reasoning"
  role: "api-review-agent"
parallel_group: "api-gate"
ownership:
  read:
    - "api/**"
    - "examples/**"
    - "docs/roadmap/evidence/**"
  write:
    - "docs/roadmap/evidence/W1-P10-abstraction-review.md"
acceptance:
  - "No implementation leak remains without explicit advanced designation."
  - "Contract freeze is recorded."
  - "Backend phases may not mutate public API without reopening this gate."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W1-P10-abstraction-review.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P10 Public abstraction leak review

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Public abstraction leak review.

## Tasks

1. Review every public field, CLI-facing concept and example.
2. Reject fields justified only by Docker, Substrate, kagent, gVisor, CNI or gateway requirements.
3. Freeze v1alpha1 contract for backend implementation.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] No implementation leak remains without explicit advanced designation.
- [x] Contract freeze is recorded.
- [x] Backend phases may not mutate public API without reopening this gate.

## Verification

```bash
go test ./...
```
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

### Handoff Record (`W1-P10`, 2026-11-22)

- **Changed files**:
  - `docs/roadmap/evidence/W1-P10-abstraction-review.md` (created: automated leak scan, field-by-field `kubeclaw.ai/v1alpha1` audit, example diff verification, Wave 0 `C-01`..`C-03` verification, formal v1alpha1 contract freeze)
  - `docs/roadmap/wave-01/W1-P10-public-abstraction-leak-review.md` (updated `status: "complete"`, checked acceptance boxes, appended handoff)
- **Repository grounding / drift**:
  - Roadmap baseline commit: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`
  - Audited commit: `HEAD` `93f4fc198c9100e82e26489d4aac651831e68470` + completed Wave 1 (`W1-P01`..`W1-P09`) working tree. No upstream external dependencies added or mutated in this gate.
- **Commands run and results**:
  - Automated 26-term and 42-term backend-leak `grep -rnEi` across `api/v1alpha1/{doc,groupversion_info,*_types,zz_generated.deepcopy}.go`, `config/crd/**`, and `examples/**`: **PASS** (0 leaks in types, fields, tags, markers, CRD YAML, deepcopy, or examples; sole hit is the negative `MUST NOT` prohibition comment in `api/v1alpha1/doc.go:4-5`).
  - `diff -u examples/openclaw.local.yaml examples/openclaw.production.yaml`: **PASS** (exact 1-line diff on `spec.runtime.target`: `local` -> `kubernetes`).
  - `go test -count=1 ./...`: **PASS** (all packages passing, including `C-01`, `C-02`, `C-03`, strict decoding, and zero-leak tests).
  - `git diff --check`: **PASS** (exit 0, clean).
- **Decisions made**:
  - **PASS & CONTRACT FREEZE**: Approved and formally froze `kubeclaw.ai/v1alpha1` (`api/v1alpha1/**`, `config/crd/bases/kubeclaw.ai_openclaws.yaml`, `examples/openclaw.{local,production}.yaml`) for Waves 2–8.
  - Confirmed only three explicit advanced/unsafe opt-in boundaries exist in `OpenClawSpec` (`spec.network.extensions`, `spec.credentials[*].unsafeAllowEnv`, `spec.model.gateway.unsafeAllowDirectEgress`), all default-off and fail-closed.
  - Recorded binding rule that Waves 2–8 backend phases may not mutate `api/v1alpha1/**` without reopening `W1-P10`.
- **Unresolved risks**:
  - Non-blocking (no API schema impact): `internal/intent/normalize.go` / `internal/model/model.go` does not yet reject `spec.model.gateway.unsafeAllowDirectEgress: true` when `spec.isolation.level: strict` (unlike `unsafeAllowEnv: true`, which is already rejected under `strict`). Tighten in `internal/intent` / compiler during `W2-P04` / `W4-P08`.
  - Runtime enforcement of `C-01` (`exec.Command` argv, zero `sh -c`) and `C-03` (rejecting memory snapshots when `IncompatibleWithMemorySnapshot` is true) remains downstream in Wave 2–4 compilers/controllers.
- **Follow-up phase IDs**:
  - Wave 2 (`W2-P01`..`W2-P09`), specifically `W2-P04`, plus `W3-P03`, `W4-P07`, `W4-P08`.
