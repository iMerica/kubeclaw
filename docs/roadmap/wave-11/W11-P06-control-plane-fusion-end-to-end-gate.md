---
id: "W11-P06"
wave: 11
title: "Control-plane fusion end-to-end gate"
status: "complete"
priority: "critical"
dependencies:
  - "W11-P01"
  - "W11-P02"
  - "W11-P03"
  - "W11-P04"
  - "W11-P05"
agent:
  tier: "reasoning"
  role: "principal-integration-reviewer"
parallel_group: "wave-11"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W11-P06-handoff.md"
acceptance:
  - "End-to-end OCE control-plane flow passes."
  - "No duplicate enterprise control plane remains reachable in supported UX."
  - "Failures are surfaced without silent downgrade."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W11-P06-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W11-P06 Control-plane fusion end-to-end gate

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Prove OCE is the universal control-plane path before backend-specific work continues.

## Tasks

1. Deploy a representative agent through KubeClaw into OCE and observe the complete revision lifecycle.
2. Verify authorization, credential mediation, status correlation and deletion.
3. Prove the old direct vanilla OpenClaw product path is not required for supported workflows.
4. Record remaining backend-specific gaps for waves 12 and 13.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] End-to-end OCE control-plane flow passes.
- [x] No duplicate enterprise control plane remains reachable in supported UX.
- [x] Failures are surfaced without silent downgrade.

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
