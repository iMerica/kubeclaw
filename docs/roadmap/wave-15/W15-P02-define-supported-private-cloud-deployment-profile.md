---
id: "W15-P02"
wave: 15
title: "Define supported private-cloud deployment profile"
status: "complete"
priority: "high"
dependencies:
  - "W15-P01"
  - "W12-P06"
agent:
  tier: "reasoning"
  role: "solution-architect"
parallel_group: "wave-15"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W15-P02-handoff.md"
acceptance:
  - "A reference private deployment profile exists."
  - "Operational responsibility boundaries are explicit."
  - "Unsupported cloud/runtime combinations are not marketed as supported."
verification:
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W15-P02-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W15-P02 Define supported private-cloud deployment profile

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Turn the architecture into a supportable customer deployment shape.

## Tasks

1. Define the reference customer-cloud topology for AWS/GCP/Azure without promising unproven parity.
2. Document ingress, identity, secrets, storage, network, observability, backup and upgrade responsibilities.
3. Separate KubeClaw-managed responsibilities from customer responsibilities.
4. Keep the profile narrow enough for a solo maintainer to support.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] A reference private deployment profile exists.
- [x] Operational responsibility boundaries are explicit.
- [x] Unsupported cloud/runtime combinations are not marketed as supported.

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
