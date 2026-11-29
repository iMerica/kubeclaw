---
id: "W6-P04"
wave: 6
title: "Model and credential CLI"
status: "complete"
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

### Drift (2026-11-28, orchestrator)

- `kubeclaw model` / `kubeclaw credential` were fail-closed stubs in `internal/cli/surface` (W6-P01).
- The policy CLI writes config through `configfile.Encode`, which drops comments; no comment-preserving editor existed.
- Production reads mediated Secrets from `<ns>` and gateway Secrets from `<ns>-gw` (`production.GatewayNamespace`); local reads `KUBECLAW_SECRET_<NAME>_<KEY>` (`dockercred.EnvResolver`).
- Mediated credentials require `env` (placeholder variable name), not stated in the phase file.

### Design decisions (user, 2026-11-28)

1. Shared comment-preserving editor in `internal/cli/configedit` (ownership expanded; also `cmd/kubeclaw/main.go`, `main_test.go`, `internal/cli/copy`, delete `internal/cli/surface`).
2. Mediated hosts not covered by any allow rule: exit 1 with `kubeclaw allow <host>` hint; never widen egress. Hosts covered only by a tls rule fall to validation (capability, exit 2).

### Implementation handoff (2026-11-28)

- Changed files: `cmd/kubeclaw/{model,credential}.go` (new), `cmd/kubeclaw/{main,main_test}.go`, `internal/cli/configedit/**` (new), `internal/cli/model/**` (new), `internal/cli/credential/**` (new), `internal/cli/copy/copy.go` (stub copy removed), `internal/cli/surface/` (deleted).
- Commands: `kubeclaw model`, `model set [--provider --model --allowed-model --unsafe-direct-egress --dry-run]`; `kubeclaw credential [list]`, `credential show <name>`, `credential set <name> --secret --key [--expose mediated|gateway] [--host --header --prefix --env] [--unsafe-allow-env] [--dry-run]`, `credential remove <name> [--dry-run]`.
- Behavior: references only; no env/Secret/key-file reads. `show`/`set` print supply instructions per target (local env var; Kubernetes Secret name/key/namespace). Edits go through yaml.Node (comments kept), are validated and normalized for the file's target, then written atomically with the file mode kept. Audit events (policy.change; policy.escape_hatch for `--unsafe-direct-egress=true` and `--unsafe-allow-env`) are emitted before the write; an audit failure blocks the write (exit 1). Hatches are set only by their explicit flag. Exit 0/1/2 (no cluster access, so no 3).
- Upstream versions: none.
- Verification: `go test ./internal/cli/model/... ./internal/cli/credential/...` ok; `go test ./internal/cli/... ./cmd/kubeclaw/...` ok; `make test-cli` ok; help-noun test green. No live checks needed (file-only commands).
- Tests: list/show instructions, instruction parity with the local resolver and deploy namespaces, set writes + comments kept + audit, rerun idempotent (no write, no event), existing-identical no-op, invalid inputs exit 1 (no write), tls-only host exit 2, dry-run no write/no audit, unsafe env audited, audit failure blocks write, canary secret in env never in output/file/audit; model show, set + idempotent rerun, invalid exit 1, hatch only explicit + audited + removable, capability exit 2, dry-run, canary.
- Unresolved risks: audit sinks are in-memory (same as `kubeclaw policy`; durable sink is W5 backlog). Policy CLI (`allow`/`deny`) still drops comments (owned by W5 package; could move to configedit). `credential set` replaces a whole entry, dropping comments inside that entry.
- Follow-ups: W6-P05 (doctor can check supply), W6-P08.

### Orchestrator acceptance (2026-11-28)

Independent blocking-only review of 0a74beb: PASS. Both acceptance items met. Non-blocking carry-items (backlog): audit "applied" emitted before write (no "failed" follow-up on write error); hatch turn-off not audited and may leave empty `gateway: {}`; `credential remove --dry-run` shows no preview; `Load` stats after read (mode race); "Kubernetes Secret" wording in `credential show` (deploy-target noun, allowed as supply instructions).
