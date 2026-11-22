---
id: "W6-P04"
wave: 6
title: "Model and credential CLI"
status: "pending"
priority: "high"
dependencies:
  - "W6-P01"
  - "W5-P03"
  - "W5-P04"
agent:
  tier: "economical"
  role: "cli-agent"
parallel_group: "ux-policy"
ownership:
  read:
    - "cmd/kubeclaw/model*.go"
    - "cmd/kubeclaw/credential*.go"
    - "internal/cli/model/**"
    - "internal/cli/credential/**"
  write:
    - "cmd/kubeclaw/model.go"
    - "cmd/kubeclaw/credential.go"
    - "internal/cli/model/**"
    - "internal/cli/credential/**"
acceptance:
  - "Secret values never appear in normal output."
  - "Commands are backend-neutral."
verification:
  - "go test ./internal/cli/model/... ./internal/cli/credential/..."
deliverables:
  - "cmd/kubeclaw/model.go"
  - "cmd/kubeclaw/credential.go"
  - "internal/cli/model/**"
  - "internal/cli/credential/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W6-P04 Model and credential CLI

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Model and credential CLI.

## Tasks

1. Provide safe config/reference management without printing secret values.
2. Separate credential reference creation from secret-store implementation.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Secret values never appear in normal output.
- [ ] Commands are backend-neutral.

## Verification

```bash
go test ./internal/cli/model/... ./internal/cli/credential/...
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
