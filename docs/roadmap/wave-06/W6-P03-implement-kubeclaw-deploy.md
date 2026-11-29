---
id: "W6-P03"
wave: 6
title: "Implement kubeclaw deploy"
status: "complete"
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

- [x] Production deploy uses same config model as dev.
- [x] Unsupported capability blocks before mutation where possible.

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

### Implementation handoff (2026-11-28)

- Changed files: `cmd/kubeclaw/deploy.go` (new), `cmd/kubeclaw/main.go`, `cmd/kubeclaw/main_test.go`, `internal/cli/deploy/{copy,deploy,cluster,sink,deploy_test}.go` (new), `internal/cli/surface/surface.go` (Deploy stub removed), `internal/backend/kubernetes/production/stack.go` (moved composer; `SkipStorage`), `internal/backend/kubernetes/production/live.go` (new: kubeconfig loader, in-process port-forward to the control plane, trust bundle, TokenRequest, kind node inspector, namespaces), `test/e2e/production/composer.go` (aliases), `go.mod`/`go.sum` (client-go portforward indirect deps: gorilla/websocket, moby/spdystream, mxk/go-flowrate).
- Upstream versions: unchanged (Agent Substrate v1.0.1, OpenClaw 2026.6.10 pinned digest, client-go v0.35.3).
- Commands: `go vet` + `go test` on `./cmd/kubeclaw/... ./internal/cli/... ./internal/backend/kubernetes/production/... ./test/e2e/production/...` ok; `make test-cli` ok; clean-worktree check before each commit.
- Unit tests (fake cluster): success from the dev config (examples/openclaw.local.yaml, target switched), dry-run changes nothing, dry-run shows cluster prep, prep needed exits 2 before mutation, invalid config, missing config, bad timeout, preflight capability exit 2 (no apply), apply capability exit 2, cluster unavailable exit 3 (connect and dry-run), rerun idempotent (plan says already deployed), not ready exit 1, `--wait=false`, `--delete`, `--namespace`/`--context`, unsafe hatch audited + warning.
- Live smoke (kind-substrate, dummy Secrets, no model call): dry-run rc 0 with zero namespaces created; missing gateway Secret gives an actionable rc 1; deploy rc 0 in about 2m; OpenClaw `/healthz` HTTP 200 through the actor proxy; rerun rc 0 (plan: already deployed); `--delete` rc 0, actor gone, user Secrets kept. Fixed during smoke: ADR-016.1 rejects snapshot fidelity NONE (now runtime default, as W4-P10); fresh-process delete needed name registration; gateway namespace (holds user Secrets) is no longer deleted.
- Decisions: see "Design decisions". Readiness = runtime Ready + sandbox verified (Agent Substrate gates on the `/healthz` wakeup probe); no URL is printed because production access goes through the control-plane proxy.
- Unresolved risks: node proxy_arp is only verifiable on kind (docker exec); other clusters fail closed with exit 2 until a generic inspector exists. Tenant worker namespace (`kubeclaw-workers-<ns>`) is left empty after delete (runtime backend behavior). Storage backend skipped (durableDir only) until live HTTPS object store lands. ADR-013 all-target rejections from frozen v1alpha1 validation exit 1, not 2 (same as dev). Errors may include backend detail text (help stays clean). Requires RBAC to create TokenRequests in the control-plane namespace.
- Follow-ups: W6-P05 (status/doctor for deployed workloads, gateway access), W6-P06 (dry-run diff), W6-P07.

### Orchestrator acceptance (2026-11-28)

Independent blocking-only review of 7cddca8..fb20b3c: FAIL (`--delete --dry-run` deleted; inline context label). Fixed in f11c320; re-review PASS. Non-blocking carry-items: generic node sysctl inspector (non-kind clusters exit 2); empty tenant worker namespace left after delete; storage skipped until live HTTPS object store; gateway access URL (W6-P05).
