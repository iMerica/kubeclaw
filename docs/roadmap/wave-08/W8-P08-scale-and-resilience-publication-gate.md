---
id: "W8-P08"
wave: 8
title: "Scale and resilience publication gate"
status: "complete"
priority: "critical"
dependencies:
  - "W8-P02"
  - "W8-P07"
agent:
  tier: "reasoning"
  role: "principal-review-agent"
parallel_group: "scale-gate"
ownership:
  read:
    - "docs/benchmarks/**"
    - "docs/roadmap/evidence/**"
  write:
    - "docs/roadmap/evidence/W8-P08-scale-gate.md"
acceptance:
  - "Published claims match measured evidence."
  - "Supported matrix is explicit."
verification:
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W8-P08-scale-gate.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W8-P08 Scale and resilience publication gate

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Scale and resilience publication gate.

## Tasks

1. Consolidate measured performance and resilience results.
2. Remove unsupported marketing claims.
3. Update compatibility support levels based on evidence.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Published claims match measured evidence.
- [x] Supported matrix is explicit.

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

- **Changed files**:
  - `docs/roadmap/evidence/W8-P08-scale-gate.md`
  - `docs/roadmap/wave-08/W8-P08-scale-and-resilience-publication-gate.md`
- **Commands run and results**:
  - `go test -race -count=1 ./test/conformance/... ./test/perf/... ./test/stress/... ./test/failure/... ./test/upgrade/... ./test/security/...` -> PASS (all 8 packages)
  - `git diff --check` -> PASS
- **Decisions made**:
  - Bounded Wave 9 publication claims strictly to measured evidence (`proven-smoke` for local `sbx` and `kind-substrate`; `pending-infra` for GKE reference cluster and numeric session scale).
- **Unresolved risks**:
  - Live reference-cluster scale/chaos/upgrade runs remain `pending-infra` and are explicitly excluded from published claims.
- **Follow-up phase IDs**: Wave 9 (`W9-P01`+).

### Orchestrator acceptance (2026-11-28)

- **Independent review**: PASS (0 blockers, 0 non-blocking items).
- **Status**: `complete` (Wave 8 complete).
