---
id: "W10-P03"
wave: 10
title: "Build the OCE to KubeClaw capability and ownership map"
status: "complete"
priority: "high"
dependencies:
  - "W10-P01"
  - "W10-P02"
agent:
  tier: "reasoning"
  role: "systems-architect"
parallel_group: "wave-10"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W10-P03-handoff.md"
acceptance:
  - "Every cross-cutting responsibility has exactly one authoritative owner."
  - "Shared responsibilities have an explicit protocol and failure model."
  - "The map identifies duplicate functionality to delete or demote."
verification:
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W10-P03-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W10-P03 Build the OCE to KubeClaw capability and ownership map

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Define one owner for every semantic responsibility across OCE and KubeClaw.

## Tasks

1. Map identity, namespace, agent, revision, authorization, audit, desired state, observed state, scheduling, activation, deletion, credentials, egress, persistence, snapshots, telemetry and upgrades.
2. Mark each responsibility OCE-owned, KubeClaw-owned, delegated to runtime backend or shared by explicit protocol.
3. Reject dual sources of truth and double reconciliation.
4. Prefer OCE for enterprise/control-plane semantics and KubeClaw for execution/security/runtime semantics where the split is real.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Every cross-cutting responsibility has exactly one authoritative owner.
- [x] Shared responsibilities have an explicit protocol and failure model.
- [x] The map identifies duplicate functionality to delete or demote.

## Verification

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
