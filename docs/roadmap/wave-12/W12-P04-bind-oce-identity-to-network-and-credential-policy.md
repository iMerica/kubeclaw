---
id: "W12-P04"
wave: 12
title: "Bind OCE identity to network and credential policy"
status: "complete"
priority: "critical"
dependencies:
  - "W12-P02"
  - "W11-P04"
agent:
  tier: "reasoning"
  role: "zero-trust-network-engineer"
parallel_group: "wave-12"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W12-P04-handoff.md"
acceptance:
  - "Runtime network and credential policy is bound to verified OCE identity."
  - "Policy cannot be weakened by workload-supplied labels or environment variables."
  - "Bypass tests remain negative."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W12-P04-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W12-P04 Bind OCE identity to network and credential policy

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Enforce KubeClaw policy using trusted OCE tenant and revision identity.

## Tasks

1. Propagate authenticated OCE identity into the runtime policy plane through a non-spoofable channel.
2. Compile existing KubeClaw egress and credential intent for each OCE revision.
3. Preserve deny-overrides-allow semantics and model-gateway/direct-provider rules.
4. Test raw IP, alternate DNS, side-channel and stale-identity bypasses.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Runtime network and credential policy is bound to verified OCE identity.
- [x] Policy cannot be weakened by workload-supplied labels or environment variables.
- [x] Bypass tests remain negative.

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
