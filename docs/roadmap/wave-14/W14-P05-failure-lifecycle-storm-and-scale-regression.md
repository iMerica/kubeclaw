---
id: "W14-P05"
wave: 14
title: "Failure, lifecycle storm and scale regression"
status: "complete"
priority: "high"
dependencies:
  - "W14-P03"
  - "W14-P04"
agent:
  tier: "reasoning"
  role: "resilience-engineer"
parallel_group: "wave-14"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W14-P05-handoff.md"
acceptance:
  - "No correctness regression appears under lifecycle storms."
  - "Measured overhead is documented rather than guessed."
  - "Failure amplification and queue growth are bounded or explicitly blocked from release."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W14-P05-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W14-P05 Failure, lifecycle storm and scale regression

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Re-run the proven resilience model with OCE inserted into the control path.

## Tasks

1. Exercise burst creation, concurrent revisions, suspend/resume storms, controller restarts and backend failures.
2. Measure added OCE control-plane overhead separately from runtime costs.
3. Verify backpressure and retry behavior do not amplify failures.
4. Record actual measurements and compare to the pre-OCE baseline if available.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] No correctness regression appears under lifecycle storms.
- [x] Measured overhead is documented rather than guessed.
- [x] Failure amplification and queue growth are bounded or explicitly blocked from release.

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
