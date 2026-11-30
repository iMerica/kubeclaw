---
id: "W15-P06"
wave: 15
title: "OCE fusion release candidate gate"
status: "complete"
priority: "critical"
dependencies:
  - "W15-P01"
  - "W15-P03"
  - "W15-P04"
  - "W15-P05"
agent:
  tier: "reasoning"
  role: "principal-release-reviewer"
parallel_group: "wave-15"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W15-P06-handoff.md"
acceptance:
  - "The release candidate uses OCE universally as control plane."
  - "Local and production differ only at the intended execution/backend layer."
  - "No critical unresolved issue is hidden."
  - "Release is reproducible from pinned artifacts and documented commands."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W15-P06-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W15-P06 OCE fusion release candidate gate

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Ship the fused architecture as the new KubeClaw baseline.

## Tasks

1. Run clean local and production installs through OCE.
2. Verify Docker Sandbox local flow, Agent Substrate production flow, policy parity, tenant isolation, credentials, persistence, suspend/resume, upgrade and rollback.
3. Confirm deprecated direct control-plane paths are removed from supported UX.
4. Require architecture, security and release evidence before marking complete.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] The release candidate uses OCE universally as control plane.
- [x] Local and production differ only at the intended execution/backend layer.
- [x] No critical unresolved issue is hidden.
- [x] Release is reproducible from pinned artifacts and documented commands.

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
