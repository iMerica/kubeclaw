---
id: "W3-P03"
wave: 3
title: "Docker network policy backend"
status: "pending"
priority: "critical"
dependencies:
  - "W3-P01"
  - "W1-P04"
agent:
  tier: "economical"
  role: "docker-policy-agent"
parallel_group: "local-policy"
ownership:
  read:
    - "internal/backend/docker/network/**"
  write:
    - "internal/backend/docker/network/**"
acceptance:
  - "Network conformance tests pass for supported semantics."
  - "Unsupported method/path/CIDR cases fail clearly."
verification:
  - "go test ./internal/backend/docker/network/..."
deliverables:
  - "internal/backend/docker/network/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P03 Docker network policy backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Docker network policy backend.

## Tasks

1. Compile KubeClaw network intent to sandbox-scoped Docker policy.
2. Use locked-down/default-deny posture.
3. Expose capability gaps from Wave 0 rather than pretending parity.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Network conformance tests pass for supported semantics.
- [ ] Unsupported method/path/CIDR cases fail clearly.

## Verification

```bash
go test ./internal/backend/docker/network/...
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
