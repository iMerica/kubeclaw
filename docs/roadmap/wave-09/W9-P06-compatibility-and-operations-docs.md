---
id: "W9-P06"
wave: 9
title: "Compatibility and operations docs"
status: "pending"
priority: "high"
dependencies:
  - "W8-P08"
agent:
  tier: "economical"
  role: "ops-writer-agent"
parallel_group: "docs-public"
ownership:
  read:
    - "docs/operations/**"
    - "docs/roadmap/COMPATIBILITY.md"
  write:
    - "docs/operations/COMPATIBILITY.md"
    - "docs/operations/UPGRADE.md"
    - "docs/operations/UNINSTALL.md"
acceptance:
  - "Support matrix matches test evidence."
  - "Upgrade/uninstall docs match commands."
verification:
  - "git diff --check"
deliverables:
  - "docs/operations/COMPATIBILITY.md"
  - "docs/operations/UPGRADE.md"
  - "docs/operations/UNINSTALL.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W9-P06 Compatibility and operations docs

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Compatibility and operations docs.

## Tasks

1. Publish tested versions, supported clusters, upgrade and uninstall semantics.
2. Do not use vague latest-version language.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Support matrix matches test evidence.
- [ ] Upgrade/uninstall docs match commands.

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
