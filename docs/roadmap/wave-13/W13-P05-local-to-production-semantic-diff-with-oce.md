---
id: "W13-P05"
wave: 13
title: "Local-to-production semantic diff with OCE"
status: "complete"
priority: "high"
dependencies:
  - "W13-P04"
  - "W12-P06"
agent:
  tier: "reasoning"
  role: "conformance-engineer"
parallel_group: "wave-13"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W13-P05-handoff.md"
acceptance:
  - "Promotion diff isolates backend differences."
  - "No policy rewrite is required to move from Docker Sandbox to Agent Substrate."
  - "Unsupported production requirements block promotion before mutation."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W13-P05-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W13-P05 Local-to-production semantic diff with OCE

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Prove promotion changes execution backend, not application/control-plane semantics.

## Tasks

1. Compare OCE resources, KubeClaw normalized intent and effective policy between local and production.
2. Report backend capability differences before deployment.
3. Ensure identity, revision, credential and policy intent remains stable across promotion.
4. Add golden conformance fixtures for representative workloads.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Promotion diff isolates backend differences.
- [x] No policy rewrite is required to move from Docker Sandbox to Agent Substrate.
- [x] Unsupported production requirements block promotion before mutation.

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
