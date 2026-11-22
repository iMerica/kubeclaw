---
id: "W0-P10"
wave: 0
title: "Production egress enforcement bake-off"
status: "blocked"
priority: "critical"
dependencies:
  - "W0-P01"
agent:
  tier: "reasoning"
  role: "network-security-agent"
parallel_group: "gateway-spikes"
ownership:
  read:
    - "hack/spikes/egress/**"
    - "docs/roadmap/evidence/**"
  write:
    - "docs/roadmap/evidence/W0-P10-production-egress.md"
acceptance:
  - "Reference production enforcement stack is recommended."
  - "Direct-IP and DNS bypass behavior is tested."
  - "Credential injection behavior is tested."
  - "Unsupported protocols are explicit."
verification:
  - "kubectl get networkpolicy -A"
  - "go test ./..."
deliverables:
  - "docs/roadmap/evidence/W0-P10-production-egress.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P10 Production egress enforcement bake-off

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production egress enforcement bake-off.

## Tasks

1. Test Agent Substrate EgressPolicy and credential injection.
2. Evaluate whether Cilium or another CNI policy layer is additionally required.
3. Test FQDN, raw IP, DNS path, TLS passthrough/interception, HTTP method/path where available and non-HTTP limitations.
4. Define fail-closed behavior and required cluster capabilities.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Reference production enforcement stack is recommended.
- [ ] Direct-IP and DNS bypass behavior is tested.
- [ ] Credential injection behavior is tested.
- [ ] Unsupported protocols are explicit.

## Verification

```bash
kubectl get networkpolicy -A
```
```bash
go test ./...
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
