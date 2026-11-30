---
id: "W11-P03"
wave: 11
title: "Integrate OCE revision lifecycle with KubeClaw lifecycle"
status: "complete"
priority: "high"
dependencies:
  - "W11-P02"
  - "W10-P03"
agent:
  tier: "reasoning"
  role: "lifecycle-engineer"
parallel_group: "wave-11"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W11-P03-handoff.md"
acceptance:
  - "Lifecycle transitions have one owner and deterministic retries."
  - "Stale revisions cannot reactivate superseded workloads."
  - "Delete and rollback paths leave no orphaned runtime resources."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W11-P03-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W11-P03 Integrate OCE revision lifecycle with KubeClaw lifecycle

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Make OCE revisions drive KubeClaw runtime activation without double reconciliation.

## Tasks

1. Map prepare, activate, stop, retire, delete and failure transitions to existing KubeClaw lifecycle semantics.
2. Define idempotency keys and retry behavior across controller boundaries.
3. Preserve suspend/resume and snapshot semantics without making snapshots authoritative application state.
4. Handle stale revisions and delete/recreate races explicitly.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Lifecycle transitions have one owner and deterministic retries.
- [x] Stale revisions cannot reactivate superseded workloads.
- [x] Delete and rollback paths leave no orphaned runtime resources.

## Verification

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
