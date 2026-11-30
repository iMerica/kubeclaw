---
id: "W13-P02"
wave: 13
title: "Bind OCE revisions to Docker Sandbox"
status: "complete"
priority: "high"
dependencies:
  - "W13-P01"
  - "W11-P03"
agent:
  tier: "reasoning"
  role: "local-runtime-engineer"
parallel_group: "wave-13"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W13-P02-handoff.md"
acceptance:
  - "kubeclaw dev launches through OCE into Docker Sandbox."
  - "Repeated reconciliation is idempotent."
  - "No direct vanilla OpenClaw launcher is required for the supported path."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W13-P02-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W13-P02 Bind OCE revisions to Docker Sandbox

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Drive the existing Docker Sandbox backend from OCE revisions.

## Tasks

1. Translate OCE revision lifecycle into Docker Sandbox create/start/stop/delete operations.
2. Preserve host-side credential mediation and network policy.
3. Keep local workspace semantics consistent with the existing implementation.
4. Ensure local resource names are deterministic and cleanup is complete.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] kubeclaw dev launches through OCE into Docker Sandbox.
- [x] Repeated reconciliation is idempotent.
- [x] No direct vanilla OpenClaw launcher is required for the supported path.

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
