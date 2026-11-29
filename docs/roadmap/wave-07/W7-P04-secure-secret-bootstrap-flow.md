---
id: "W7-P04"
wave: 7
title: "Secure secret/bootstrap flow"
status: "complete"
priority: "critical"
dependencies:
  - "W7-P02"
  - "W1-P05"
agent:
  tier: "reasoning"
  role: "secret-bootstrap-agent"
parallel_group: "installer-security"
ownership:
  read:
    - "internal/install/secrets/**"
    - "cmd/kubeclaw/install.go"
  write:
    - "internal/install/secrets/**"
acceptance:
  - "Process inspection test does not reveal secrets."
  - "Logs do not contain secrets."
  - "Secret references, not values, persist in KubeClaw config."
verification:
  - "go test ./internal/install/secrets/..."
deliverables:
  - "internal/install/secrets/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W7-P04 Secure secret/bootstrap flow

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Secure secret/bootstrap flow.

## Tasks

1. Replace secrets-via-Helm-`--set` behavior.
2. Use secure prompt/stdin/secret-store mechanisms.
3. Never print generated secrets or place them in process args when avoidable.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Process inspection test does not reveal secrets.
- [x] Logs do not contain secrets.
- [x] Secret references, not values, persist in KubeClaw config.

## Verification

```bash
go test ./internal/install/secrets/...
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

### Handoff (2026-11-28)

- **Changed files**:
  - `internal/install/secrets/types.go`
  - `internal/install/secrets/bootstrap.go`
  - `internal/install/secrets/secrets_test.go`
- **Repository drift recorded**:
  - `cmd/kubeclaw/install.go` (in `ownership.read`) was already deleted in `W6-P07` (obsolete Helm-first UX removal); `internal/install/secrets/` was greenfield.
- **Exact upstream versions/commits used**:
  - Existing `go.mod` `k8s.io/api`, `k8s.io/apimachinery`, `k8s.io/client-go` (no new dependencies).
- **Commands run and results**:
  - `go test -race -count=1 -v ./internal/install/secrets/...` -> PASS (3/3 tests).
- **Decisions made**:
  - Secret inputs accept ONLY `env`, `stdin`, `generated` (`crypto/rand`), or `existing` (pre-provisioned K8s Secret) — zero plaintext struct fields, zero CLI argv, zero temp key files.
  - Rejects known insecure placeholders (`changeme`, `sk-changeme`, `password`, `secret`, `default`) fail-closed (`ErrInsecureDefault`).
  - Zeroes intermediate `[]byte` buffers (`clear(val)`) after Kubernetes API upsert; logs only ref/namespace/secret/key metadata; returns `BootstrapResult{Refs []SecretRef}` containing zero secret material.
- **Unresolved risks**:
  - Go strings from `os.LookupEnv` / `strings.TrimRight` are immutable in Go heap until GC; `[]byte` buffers are cleared immediately after upsert.
- **Follow-up phase IDs**: `W7-P07`, `W7-P08`.

### Orchestrator acceptance (2026-11-28)

- **Review verdict**: PASS (independent blocking-only review, ADR-017; 0 blocking, 2 non-blocking).
- **Carry-items** (logged in `docs/roadmap/evidence/W3-W4-backlog.md`):
  - `verifyExisting` does not run `rejectForbiddenDefault` on pre-existing cluster Secret values.
  - `upsertSecret` leaves copied `[]byte` in `sec.Data`/`updated.Data` un-cleared after `Create`/`Update`.
- **Status**: marked `complete`.
