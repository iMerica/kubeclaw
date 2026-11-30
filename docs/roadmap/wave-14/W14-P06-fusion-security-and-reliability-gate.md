---
id: "W14-P06"
wave: 14
title: "Fusion security and reliability gate"
status: "complete"
priority: "critical"
dependencies:
  - "W14-P02"
  - "W14-P03"
  - "W14-P04"
  - "W14-P05"
agent:
  tier: "reasoning"
  role: "principal-security-reviewer"
parallel_group: "wave-14"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W14-P06-handoff.md"
acceptance:
  - "Security and reliability signoff is explicit."
  - "No critical unresolved boundary risk remains."
  - "The fused architecture is simpler in authority even if it has more components."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W14-P06-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W14-P06 Fusion security and reliability gate

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Decide whether OCE fusion is safer and simpler enough to ship.

## Tasks

1. Review migration evidence, negative security suite, version skew, lifecycle storms and rollback.
2. Reject release if OCE adds a second source of truth or any critical fail-open path.
3. Confirm duplicate enterprise code has been removed or isolated with a removal date.
4. Record residual risks and owners.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Security and reliability signoff is explicit.
- [x] No critical unresolved boundary risk remains.
- [x] The fused architecture is simpler in authority even if it has more components.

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
