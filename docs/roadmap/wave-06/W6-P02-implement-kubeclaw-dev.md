---
id: "W6-P02"
wave: 6
title: "Implement kubeclaw dev"
status: "pending"
priority: "critical"
dependencies:
  - "W6-P01"
  - "W3-P07"
agent:
  tier: "economical"
  role: "cli-agent"
parallel_group: "ux-local"
ownership:
  read:
    - "cmd/kubeclaw/dev.go"
    - "internal/cli/dev/**"
  write:
    - "cmd/kubeclaw/dev.go"
    - "internal/cli/dev/**"
acceptance:
  - "Fresh developer flow starts local OpenClaw."
  - "Errors are actionable."
verification:
  - "go test ./internal/cli/dev/..."
deliverables:
  - "cmd/kubeclaw/dev.go"
  - "internal/cli/dev/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W6-P02 Implement kubeclaw dev

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Implement kubeclaw dev.

## Tasks

1. Load/validate config, select local backend and launch OpenClaw.
2. Print concise status and next steps.
3. Support non-interactive CI usage where upstream permits.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Fresh developer flow starts local OpenClaw.
- [ ] Errors are actionable.

## Verification

```bash
go test ./internal/cli/dev/...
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

- `kubeclaw dev` is a fail-closed stub in `internal/cli/surface` (W6-P01); `cmd/kubeclaw/dev.go` and `internal/cli/dev/` do not exist. Help copy lives in `internal/cli/copy`.
- The only composition of the local backends (runtime, storage, network, credential, tools, launcher, doctor) is `test/e2e/local/composer.go` (`Stack.Up/Down`), a test package. Production code has no composed local backend (backlog: "No composed local `backend.Backend`").
- The gateway runs as a host child (`sbx exec ... gateway`, `execProcessStarter`); the supervising v3 kit is opt-in (`SupervisingKit`, default off). The gateway lives only while the starting process lives.
- Secrets resolve via `dockercred.EnvResolver` (`KUBECLAW_SECRET_<NAME>_<KEY>`); no host secret store is wired.
- No local Model Gateway: `expose: gateway` model credentials (as in `examples/openclaw.local.yaml`) fail closed locally unless `spec.model.unsafeAllowDirectEgress: true` (ADR-021.3).

### Design decisions (user, 2026-11-28)

1. Composer moves from `test/e2e/local/composer.go` to `internal/backend/docker/local` (ownership expanded); the e2e gate imports it unchanged.
2. Exit codes: 0 ok, 1 config/runtime/health, 2 capability (ADR-013/021), 3 local runtime unavailable.
3. Foreground supervisor only; Ctrl-C/SIGTERM stops the gateway cleanly, keeps sandbox and state. `--wait=false` for CI smoke, `--down` full teardown, `--timeout`. `--detach` deferred (needs supervising kit).
4. `--init` writes a minimal local config with `unsafeAllowDirectEgress: true` (commented as unsafe); `dev` prints an audit line when the hatch is set.
5. Rerun: per-workload lock file; live holder exits 1, stale lock reclaimed, `Up` idempotent.
