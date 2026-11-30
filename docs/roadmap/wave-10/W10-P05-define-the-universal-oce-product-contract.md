---
id: "W10-P05"
wave: 10
title: "Define the universal OCE product contract"
status: "complete"
priority: "high"
dependencies:
  - "W10-P03"
  - "W10-P04"
agent:
  tier: "reasoning"
  role: "product-architecture-reviewer"
parallel_group: "wave-10"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W10-P05-handoff.md"
acceptance:
  - "No user-facing OCE versus vanilla OpenClaw fork remains."
  - "Local and production share OCE control-plane semantics."
  - "Execution backend remains the only intentional fork."
verification:
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W10-P05-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W10-P05 Define the universal OCE product contract

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Make OCE the universal control plane without creating OCE-versus-vanilla product modes.

## Tasks

1. Define OCE as the default and only supported control-plane foundation for KubeClaw product flows.
2. Retain exactly two execution targets: local Docker Sandbox development and production Agent Substrate.
3. Define local mode as developer/test ergonomics, not a separate standalone product.
4. Specify what kubeclaw dev and kubeclaw deploy mean after OCE fusion.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] No user-facing OCE versus vanilla OpenClaw fork remains.
- [x] Local and production share OCE control-plane semantics.
- [x] Execution backend remains the only intentional fork.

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
