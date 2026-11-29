---
id: "W9-P05"
wave: 9
title: "Canonical demo and recording script"
status: "rejected"
priority: "high"
dependencies:
  - "W9-P01"
  - "W9-P02"
  - "W9-P03"
  - "W9-P04"
agent:
  tier: "economical"
  role: "demo-agent"
parallel_group: "demo"
ownership:
  read:
    - "demo/**"
  write:
    - "demo/README.md"
    - "demo/run.sh"
    - "demo/config.yaml"
acceptance:
  - "Demo runs from clean documented prerequisites."
  - "It proves the abstraction rather than only showing a UI."
verification:
  - "shellcheck demo/run.sh"
deliverables:
  - "demo/README.md"
  - "demo/run.sh"
  - "demo/config.yaml"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W9-P05 Canonical demo and recording script

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Canonical demo and recording script.

## Tasks

1. Automate: local dev, denied request, allow GitHub, credential mediation, production dry-run, production deploy, audit/status.
2. Keep demo reproducible.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Demo runs from clean documented prerequisites.
- [ ] It proves the abstraction rather than only showing a UI.

## Verification

```bash
shellcheck demo/run.sh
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

### Orchestrator disposition (2026-11-29)

- **Status:** `rejected` (user decision: canonical demo script is scope creep; skipped).
