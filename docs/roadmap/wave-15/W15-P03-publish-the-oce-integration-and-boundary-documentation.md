---
id: "W15-P03"
wave: 15
title: "Publish the OCE integration and boundary documentation"
status: "complete"
priority: "high"
dependencies:
  - "W15-P02"
  - "W14-P01"
agent:
  tier: "economical"
  role: "technical-writer"
parallel_group: "wave-15"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W15-P03-handoff.md"
acceptance:
  - "Architecture docs match code and ADRs."
  - "A reader can identify OCE-owned versus KubeClaw-owned behavior."
  - "The value proposition does not depend on generic Kubernetes novelty."
verification:
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W15-P03-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W15-P03 Publish the OCE integration and boundary documentation

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Explain exactly why KubeClaw exists on top of OCE.

## Tasks

1. Document OCE as control plane and KubeClaw as secure execution/runtime layer.
2. Document the two execution targets and local developer role.
3. Publish ownership, trust boundaries, policy flow and lifecycle diagrams.
4. Explicitly state what KubeClaw does not build: duplicate orgs, IAM, RBAC, revisions or enterprise admin.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Architecture docs match code and ADRs.
- [x] A reader can identify OCE-owned versus KubeClaw-owned behavior.
- [x] The value proposition does not depend on generic Kubernetes novelty.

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
