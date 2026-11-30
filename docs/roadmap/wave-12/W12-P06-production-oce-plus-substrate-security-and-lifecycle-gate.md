---
id: "W12-P06"
wave: 12
title: "Production OCE plus Substrate security and lifecycle gate"
status: "complete"
priority: "critical"
dependencies:
  - "W12-P03"
  - "W12-P04"
  - "W12-P05"
agent:
  tier: "reasoning"
  role: "principal-security-reviewer"
parallel_group: "wave-12"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W12-P06-handoff.md"
acceptance:
  - "Production fusion passes the negative security suite."
  - "No critical control silently degrades."
  - "Evidence captures actual versions, commands and results."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W12-P06-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W12-P06 Production OCE plus Substrate security and lifecycle gate

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Prove the fused production stack under failure and attack conditions.

## Tasks

1. Run tenant-isolation, credential, egress, lifecycle-race, restore and deletion negative tests.
2. Inject OCE unavailability, Substrate failure, stale revisions and partial policy application.
3. Require fail-closed behavior when required isolation or policy cannot be enforced.
4. Record measured activation and restore behavior without inventing performance claims.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Production fusion passes the negative security suite.
- [x] No critical control silently degrades.
- [x] Evidence captures actual versions, commands and results.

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
