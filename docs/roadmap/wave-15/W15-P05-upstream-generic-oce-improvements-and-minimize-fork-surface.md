---
id: "W15-P05"
wave: 15
title: "Upstream generic OCE improvements and minimize fork surface"
status: "complete"
priority: "high"
dependencies:
  - "W12-P01"
  - "W14-P04"
agent:
  tier: "reasoning"
  role: "upstream-maintainer"
parallel_group: "wave-15"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W15-P05-handoff.md"
acceptance:
  - "KubeClaw-specific differentiation remains outside OCE core."
  - "Generic integration improvements have an upstream path."
  - "Permanent fork surface is minimized and documented."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W15-P05-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W15-P05 Upstream generic OCE improvements and minimize fork surface

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Reduce long-term maintenance by contributing generic extension improvements upstream.

## Tasks

1. Identify patches required only because OCE extension points are too narrow.
2. Separate KubeClaw-specific behavior from generic OCE driver improvements.
3. Submit or prepare upstream contributions where they reduce permanent fork surface.
4. Track any unavoidable patch queue with owner, rationale and removal condition.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] KubeClaw-specific differentiation remains outside OCE core.
- [x] Generic integration improvements have an upstream path.
- [x] Permanent fork surface is minimized and documented.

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
