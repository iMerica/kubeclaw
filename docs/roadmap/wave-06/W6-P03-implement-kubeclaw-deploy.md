---
id: "W6-P03"
wave: 6
title: "Implement kubeclaw deploy"
status: "pending"
priority: "critical"
dependencies:
  - "W6-P01"
  - "W4-P10"
agent:
  tier: "economical"
  role: "cli-agent"
parallel_group: "ux-prod"
ownership:
  read:
    - "cmd/kubeclaw/deploy.go"
    - "internal/cli/deploy/**"
  write:
    - "cmd/kubeclaw/deploy.go"
    - "internal/cli/deploy/**"
acceptance:
  - "Production deploy uses same config model as dev."
  - "Unsupported capability blocks before mutation where possible."
verification:
  - "go test ./internal/cli/deploy/..."
deliverables:
  - "cmd/kubeclaw/deploy.go"
  - "internal/cli/deploy/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W6-P03 Implement kubeclaw deploy

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Implement kubeclaw deploy.

## Tasks

1. Validate cluster capabilities, submit/reconcile production intent and wait for readiness.
2. Do not generate user-managed Agent Substrate manifests.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Production deploy uses same config model as dev.
- [ ] Unsupported capability blocks before mutation where possible.

## Verification

```bash
go test ./internal/cli/deploy/...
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

### Drift (2026-11-28, orchestrator)

- `kubeclaw deploy` is a fail-closed stub in `internal/cli/surface` (exit 1).
- The production composer is `test/e2e/production/composer.go` (test package). Live client wiring (ateapi port-forward, ServiceAccount TokenRequest, servicedns trust bundle, kind node inspector, credential/model appliers) exists only in `_test.go` files.
- No live storage client: HTTPS object store gap (ADR-016.5). W4-P10 used a fake storage client and substrate durableDir.
- `bootstrap.ReconcileEnvironment` mutates nodes (proxy_arp) and the egress DNS ConfigMap; the live gate ran it before deploy.

### Design decisions (user, 2026-11-28)

1. Composer moves to `internal/backend/kubernetes/production` with a kubeconfig-based live client builder (in-process port-forward to ateapi); `test/e2e/production` imports it through aliases. Ownership expanded.
2. Persistence uses substrate durableDir; config that needs object-store snapshots exits 2 with an actionable error.
3. Deploy never mutates cluster infrastructure. Missing cluster prep fails preflight with exit 2 naming the fix; `--dry-run` shows it.
4. Same config file as dev; placement overridden in memory to kubernetes (`--context`, `--namespace`). Order: load/validate, capability check (exit 2, before mutation), cluster reachable (exit 3), preflight (exit 2), `--dry-run` (zero writes, exit 0), idempotent apply, health wait (`--wait`, `--timeout`), status and next steps. `--delete` tears down. Non-interactive. Exit 0/1/2/3 as dev.
