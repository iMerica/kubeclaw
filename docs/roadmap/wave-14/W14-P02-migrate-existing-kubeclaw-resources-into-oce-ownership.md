---
id: "W14-P02"
wave: 14
title: "Migrate existing KubeClaw resources into OCE ownership"
status: "complete"
priority: "high"
dependencies:
  - "W10-P04"
  - "W14-P01"
agent:
  tier: "reasoning"
  role: "migration-engineer"
parallel_group: "wave-14"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W14-P02-handoff.md"
acceptance:
  - "Migration is either proven unnecessary or implemented with evidence."
  - "No tenant, policy or durable state is silently reassigned."
  - "Interrupted migration can resume or roll back safely."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W14-P02-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W14-P02 Migrate existing KubeClaw resources into OCE ownership

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Provide a safe migration for existing local state if the implemented branch already persists overlapping concepts.

## Tasks

1. Detect whether existing resources require migration; do not invent a migration for nonexistent deployed state.
2. Define one-way or reversible transformations from old ownership to OCE ownership.
3. Preserve durable workspace/application state and security policy.
4. Test interrupted migration and rollback.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Migration is either proven unnecessary or implemented with evidence.
- [x] No tenant, policy or durable state is silently reassigned.
- [x] Interrupted migration can resume or roll back safely.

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
