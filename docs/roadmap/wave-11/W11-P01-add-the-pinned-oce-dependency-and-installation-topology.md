---
id: "W11-P01"
wave: 11
title: "Add the pinned OCE dependency and installation topology"
status: "complete"
priority: "high"
dependencies:
  - "W10-P06"
agent:
  tier: "economical"
  role: "integration-engineer"
parallel_group: "wave-11"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W11-P01-handoff.md"
acceptance:
  - "Fresh installs resolve the exact pinned OCE artifacts."
  - "Version skew is detected before mutation."
  - "OCE can be installed and removed without corrupting KubeClaw durable state."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W11-P01-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W11-P01 Add the pinned OCE dependency and installation topology

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Make OCE a first-class pinned dependency of KubeClaw.

## Tasks

1. Add pinned OCE artifacts and checksums/digests using the existing dependency mechanism.
2. Define the smallest supported local OCE topology and the production OCE topology.
3. Make installation idempotent and fail closed on incompatible versions.
4. Do not fork OCE unless a documented contract gap requires it.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Fresh installs resolve the exact pinned OCE artifacts.
- [x] Version skew is detected before mutation.
- [x] OCE can be installed and removed without corrupting KubeClaw durable state.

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
