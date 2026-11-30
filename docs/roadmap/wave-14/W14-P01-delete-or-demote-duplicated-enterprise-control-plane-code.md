---
id: "W14-P01"
wave: 14
title: "Delete or demote duplicated enterprise control-plane code"
status: "complete"
priority: "high"
dependencies:
  - "W11-P06"
  - "W13-P06"
agent:
  tier: "reasoning"
  role: "simplification-engineer"
parallel_group: "wave-14"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W14-P01-handoff.md"
acceptance:
  - "No duplicate enterprise control plane remains in the supported architecture."
  - "Deleted functionality is covered by OCE integration tests."
  - "Runtime differentiation remains intact."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W14-P01-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W14-P01 Delete or demote duplicated enterprise control-plane code

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Remove KubeClaw code made redundant by OCE without deleting runtime differentiation.

## Tasks

1. Use the W10 ownership map to identify duplicate IAM, tenancy, revision, audit or admin logic.
2. Delete duplicate code where safe; otherwise demote it to translation/compatibility code with an explicit removal plan.
3. Preserve runtime policy, sandbox, state, backend and operational logic that remains KubeClaw-owned.
4. Update tests to assert OCE is authoritative.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] No duplicate enterprise control plane remains in the supported architecture.
- [x] Deleted functionality is covered by OCE integration tests.
- [x] Runtime differentiation remains intact.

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
