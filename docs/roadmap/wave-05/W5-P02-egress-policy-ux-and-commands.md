---
id: "W5-P02"
wave: 5
title: "Egress policy UX and commands"
status: "pending"
priority: "critical"
dependencies:
  - "W5-P01"
agent:
  tier: "economical"
  role: "cli-policy-agent"
parallel_group: "policy-ux"
ownership:
  read:
    - "cmd/kubeclaw/policy*.go"
    - "cmd/kubeclaw/allow*.go"
    - "cmd/kubeclaw/deny*.go"
    - "internal/cli/policy/**"
  write:
    - "cmd/kubeclaw/policy.go"
    - "cmd/kubeclaw/allow.go"
    - "cmd/kubeclaw/deny.go"
    - "internal/cli/policy/**"
acceptance:
  - "`kubeclaw allow` and `deny` do not mention Docker/Cilium/Substrate."
  - "Policy check explains unsupported capability."
verification:
  - "go test ./cmd/kubeclaw/... ./internal/cli/policy/..."
deliverables:
  - "cmd/kubeclaw/policy.go"
  - "cmd/kubeclaw/allow.go"
  - "cmd/kubeclaw/deny.go"
  - "internal/cli/policy/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W5-P02 Egress policy UX and commands

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Egress policy UX and commands.

## Tasks

1. Implement add/remove/list/check policy operations against KubeClaw config/intent.
2. Make commands backend-neutral.
3. Include dry-run capability validation.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] `kubeclaw allow` and `deny` do not mention Docker/Cilium/Substrate.
- [ ] Policy check explains unsupported capability.

## Verification

```bash
go test ./cmd/kubeclaw/... ./internal/cli/policy/...
```

## Handoff

Before requesting review, append:

- changed files
- exact upstream versions/commits used
- commands run and results
- decisions made
- unresolved risks
- follow-up phase IDs

Set front matter `status: review`. The orchestrator, not the implementation subagent, marks the phase `complete`.
