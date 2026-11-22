---
id: "W9-P03"
wave: 9
title: "Security and threat-model docs"
status: "pending"
priority: "critical"
dependencies:
  - "W8-P07"
agent:
  tier: "reasoning"
  role: "security-writer-agent"
parallel_group: "docs-security"
ownership:
  read:
    - "SECURITY.md"
    - "docs/security/**"
  write:
    - "SECURITY.md"
    - "docs/security/THREAT_MODEL.md"
    - "docs/security/POLICY.md"
    - "docs/security/CREDENTIALS.md"
acceptance:
  - "No unsupported security claim remains."
  - "Known limitations are explicit."
verification:
  - "git diff --check"
deliverables:
  - "SECURITY.md"
  - "docs/security/THREAT_MODEL.md"
  - "docs/security/POLICY.md"
  - "docs/security/CREDENTIALS.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W9-P03 Security and threat-model docs

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Security and threat-model docs.

## Tasks

1. Publish real trust boundaries, defaults, known limitations and failure semantics.
2. Document Docker hostname-policy limitations and production protocol limitations where still relevant.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] No unsupported security claim remains.
- [ ] Known limitations are explicit.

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
