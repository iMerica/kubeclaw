---
id: "W12-P02"
wave: 12
title: "Implement OCE to Agent Substrate execution adapter"
status: "complete"
priority: "high"
dependencies:
  - "W12-P01"
agent:
  tier: "reasoning"
  role: "runtime-integration-engineer"
parallel_group: "wave-12"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W12-P02-handoff.md"
acceptance:
  - "OCE can prepare, activate, stop and retire production revisions through Agent Substrate."
  - "Repeated reconciliation creates no duplicate runtimes."
  - "Runtime identity cannot be confused across tenants or revisions."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W12-P02-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W12-P02 Implement OCE to Agent Substrate execution adapter

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Connect OCE revision execution to the proven Agent Substrate backend.

## Tasks

1. Implement the selected adapter against actual pinned OCE contracts.
2. Translate immutable revision identity into Substrate workload identity and placement.
3. Preserve existing suspension, restoration and durable state semantics.
4. Make retries idempotent and cleanup finalizer-safe.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] OCE can prepare, activate, stop and retire production revisions through Agent Substrate.
- [x] Repeated reconciliation creates no duplicate runtimes.
- [x] Runtime identity cannot be confused across tenants or revisions.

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
