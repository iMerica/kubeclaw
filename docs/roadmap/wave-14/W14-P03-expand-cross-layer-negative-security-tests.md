---
id: "W14-P03"
wave: 14
title: "Expand cross-layer negative security tests"
status: "complete"
priority: "critical"
dependencies:
  - "W12-P06"
  - "W13-P06"
agent:
  tier: "reasoning"
  role: "adversarial-security-engineer"
parallel_group: "wave-14"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W14-P03-handoff.md"
acceptance:
  - "All critical boundary attacks have automated negative tests."
  - "Security failures block release."
  - "Tests prove no path bypasses KubeClaw runtime policy through OCE APIs."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W14-P03-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W14-P03 Expand cross-layer negative security tests

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Attack the new OCE/KubeClaw boundary rather than only the individual layers.

## Tasks

1. Test tenant identity spoofing, direct OCE API misuse, stale revision activation, controller races, policy lag, direct provider bypass, raw IP/DNS bypass, credential leakage, snapshot replay and deletion races.
2. Test both local and production where semantics should match.
3. Make expected-deny behavior part of CI.
4. Capture any OCE-specific trust assumptions in the threat model.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] All critical boundary attacks have automated negative tests.
- [x] Security failures block release.
- [x] Tests prove no path bypasses KubeClaw runtime policy through OCE APIs.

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
