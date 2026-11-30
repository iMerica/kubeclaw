---
id: "W13-P01"
wave: 13
title: "Define the minimal local OCE topology"
status: "complete"
priority: "high"
dependencies:
  - "W11-P06"
agent:
  tier: "reasoning"
  role: "developer-experience-architect"
parallel_group: "wave-13"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W13-P01-handoff.md"
acceptance:
  - "Local mode starts one documented OCE topology."
  - "Local behavior exercises the same identity, revision and authorization concepts as production."
  - "The topology is small enough for routine developer use."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W13-P01-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W13-P01 Define the minimal local OCE topology

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Keep local mode lightweight while preserving OCE control-plane semantics.

## Tasks

1. Identify the smallest supported OCE services needed for local KubeClaw development.
2. Reuse OCE local-development facilities where they reduce custom machinery.
3. Do not create a hidden vanilla OpenClaw fallback for convenience.
4. Define startup, teardown and state reset behavior.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Local mode starts one documented OCE topology.
- [x] Local behavior exercises the same identity, revision and authorization concepts as production.
- [x] The topology is small enough for routine developer use.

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
