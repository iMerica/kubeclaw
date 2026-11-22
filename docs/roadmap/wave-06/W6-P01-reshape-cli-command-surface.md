---
id: "W6-P01"
wave: 6
title: "Reshape CLI command surface"
status: "pending"
priority: "critical"
dependencies:
  - "W5-P07"
agent:
  tier: "reasoning"
  role: "cli-architecture-agent"
parallel_group: "ux-core"
ownership:
  read:
    - "cmd/kubeclaw/**"
    - "internal/cli/**"
  write:
    - "cmd/kubeclaw/main.go"
    - "internal/cli/**"
acceptance:
  - "CLI help teaches KubeClaw concepts."
  - "Normal commands do not expose backend nouns."
verification:
  - "go test ./cmd/kubeclaw/..."
deliverables:
  - "cmd/kubeclaw/main.go"
  - "internal/cli/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W6-P01 Reshape CLI command surface

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Reshape CLI command surface.

## Tasks

1. Replace Helm-manager framing with KubeClaw platform framing.
2. Define command hierarchy for dev, deploy, policy, model, credential, status and doctor.
3. Mark obsolete commands for deletion.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] CLI help teaches KubeClaw concepts.
- [ ] Normal commands do not expose backend nouns.

## Verification

```bash
go test ./cmd/kubeclaw/...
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
