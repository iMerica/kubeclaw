---
id: "W10-P06"
wave: 10
title: "OCE fusion architecture gate"
status: "complete"
priority: "critical"
dependencies:
  - "W10-P02"
  - "W10-P04"
  - "W10-P05"
agent:
  tier: "reasoning"
  role: "principal-architecture-reviewer"
parallel_group: "wave-10"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W10-P06-handoff.md"
acceptance:
  - "Architecture ADR is accepted."
  - "All unresolved collisions are explicitly blocking or deferred."
  - "The implementation path requires no dual control plane."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W10-P06-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W10-P06 OCE fusion architecture gate

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Approve the ownership boundary before implementation begins.

## Tasks

1. Review OCE source evidence, local implementation inventory and collision report.
2. Reject any design that recreates OCE IAM, org, namespace, revision or audit semantics without a demonstrated gap.
3. Reject any design that weakens existing KubeClaw runtime security or backend parity.
4. Record the final boundary in an ADR and unblock wave 11.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Architecture ADR is accepted.
- [x] All unresolved collisions are explicitly blocking or deferred.
- [x] The implementation path requires no dual control plane.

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
