---
id: "W10-P01"
wave: 10
title: "Inventory the implemented branch, ADRs and ownership boundaries"
status: "complete"
priority: "high"
dependencies:
  []
agent:
  tier: "reasoning"
  role: "principal-architect"
parallel_group: "wave-10"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W10-P01-handoff.md"
acceptance:
  - "A current-state inventory exists and references the actual local implementation."
  - "Every controller and CRD has a named owner."
  - "No OCE integration work begins from reconstructed assumptions."
verification:
  - "git status --short"
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W10-P01-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W10-P01 Inventory the implemented branch, ADRs and ownership boundaries

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Capture the actual completed implementation before changing ownership.

## Tasks

1. Inventory current CRDs, controllers, APIs, runtime adapters, policy engines, persistence paths, lifecycle state, CLI surfaces and ADRs.
2. Record which components are authoritative versus generated or derived.
3. Map every existing controller to the resources it reads, writes and finalizes.
4. Record implementation drift from waves 0-9 without treating that drift as failure.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] A current-state inventory exists and references the actual local implementation.
- [x] Every controller and CRD has a named owner.
- [x] No OCE integration work begins from reconstructed assumptions.

## Verification

```bash
git status --short
```
```bash
go test ./...
```
```bash
git diff --check
```

Add phase-specific integration or negative tests discovered during implementation. Record exact commands and results in the handoff.

## Handoff

Before requesting review, append:

- changed files
- exact OCE and upstream versions/commits used
- commands run and results
- ownership or contract decisions made
- unresolved risks
- follow-up phase IDs

Set front matter `status: review`. The orchestrator, not the implementation subagent, marks the phase `complete`.
