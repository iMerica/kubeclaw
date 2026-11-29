---
id: "W9-P07"
wave: 9
title: "Upstream contribution map"
status: "rejected"
priority: "medium"
dependencies:
  - "W9-P02"
  - "W9-P03"
agent:
  tier: "reasoning"
  role: "upstream-strategy-agent"
parallel_group: "upstream"
ownership:
  read:
    - "docs/upstream/**"
  write:
    - "docs/upstream/CONTRIBUTIONS.md"
acceptance:
  - "Every carried patch has an upstream-or-own rationale."
  - "Top contribution candidates include concrete issue/PR targets."
verification:
  - "git diff --check"
deliverables:
  - "docs/upstream/CONTRIBUTIONS.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W9-P07 Upstream contribution map

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Upstream contribution map.

## Tasks

1. Identify patches/adapters that should be upstreamed to Agent Substrate, kagent, gVisor, Docker or gateway projects.
2. Prioritize contributions that reduce KubeClaw maintenance and increase project visibility.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Every carried patch has an upstream-or-own rationale.
- [ ] Top contribution candidates include concrete issue/PR targets.

## Verification

```bash
git diff --check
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

- **Status:** `rejected` (user decision: upstream contribution map is scope creep; skipped).
