---
id: "W3-P02"
wave: 3
title: "Local workspace and persistence backend"
status: "complete"
priority: "critical"
dependencies:
  - "W3-P01"
  - "W0-P07"
agent:
  tier: "economical"
  role: "docker-storage-agent"
parallel_group: "local-runtime"
ownership:
  read:
    - "internal/backend/docker/storage/**"
  write:
    - "internal/backend/docker/storage/**"
acceptance:
  - "Storage conformance tests pass."
  - "Host workspace scope is minimal and explicit."
verification:
  - "go test ./internal/backend/docker/storage/..."
deliverables:
  - "internal/backend/docker/storage/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P02 Local workspace and persistence backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Local workspace and persistence backend.

## Tasks

1. Map workspace and durable state intent to supported Docker Sandbox persistence behavior.
2. Protect host paths from accidental over-mounting.
3. Document deletion semantics.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Storage conformance tests pass.
- [x] Host workspace scope is minimal and explicit.

## Verification

```bash
go test ./internal/backend/docker/storage/...
```

## Handoff

- **Changed files**:
  - `internal/backend/docker/storage/backend.go` (`backend.StorageBackend` implementation: `EnsureStorage`, `DeleteStorage`, `DurabilityTier`, `ResolveLayout`, `Layout`, `Capabilities`)
  - `internal/backend/docker/storage/pathguard.go` (host path over-mount & symlink-escape guard `ValidateHostPath`, `ValidateBaseRoot`)
  - `internal/backend/docker/storage/layout.go` (ADR-011 4-tier local `StorageLayout`, `virtiofs` `MountSpec`, `Metadata`)
  - `internal/backend/docker/storage/atomic.go` (tear-free `AtomicWriteFile` `fsync+rename` helper and `ScanZeroSecrets` / `ScanDirectoryZeroSecrets`)
  - `internal/backend/docker/storage/storage_test.go` (unit, security-negative, concurrency, and `conformance.RunPortableSuite` tests)
  - `docs/roadmap/wave-03/W3-P02-local-workspace-and-persistence-backend.md` (acceptance checklist, status `review`, handoff)
- **Exact upstream versions/commits used**:
  - `sbx` CLI & `sandboxd` `v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`, per `docs/roadmap/evidence/W0-P07-persistence.md`)
  - `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4`
  - `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`
- **Commands run and results**:
  - `go test -v -race -count=1 ./internal/backend/docker/storage/... && go vet ./internal/backend/docker/storage/...`: PASS (`ok github.com/iMerica/kubeclaw/internal/backend/docker/storage 3.331s`, all unit, path-guard including dangling-symlink/darwin-case/alias regressions, concurrent atomic write, zero-secrets, and `conformance.RunPortableSuite` `Storage`/`OwnershipAndCleanupIntegration`/`StatusRollup` tests passed; `go vet` exit `0`).
- **Decisions made**:
  - **4-tier local mapping (ADR-011)**: Tier 1 (`workspace`) and Tier 2 (`/home/node/.openclaw`) map to explicit `virtiofs` host directories (`<WS_DIR>` and `<STATE_DIR>:/home/node/.openclaw`), reporting `DurabilityTierExternalStorage` when `Persistence.Enabled=true` and `DurabilityTierEphemeral` when `Persistence.Enabled=false`. Tier 3 (`/tmp`, `/var/tmp`, `/run`, `/dev/shm`, rootfs overlay) is documented as ephemeral; Tier 4 snapshots are unused (`SupportsSnapshots: false`).
  - **Host path over-mount protection**: Rejects `/`, `$HOME`, `/Users`, `/home`, `/etc`, `/var` (except user/test temp subdirs `/var/folders/...`, `/var/tmp/...`), `/System`, `/Library`, `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `~/.docker`, `..` traversal, `:`, leading `-`, control chars, symlink escapes outside `BaseDir` (including dangling symlinks via `os.Lstat` + recursive `os.Readlink` with loop guard), case-insensitive forbidden paths on `darwin`, `sandboxRoot` escapes in `DeleteStorage`/`DurabilityTier`/`Layout`, and lexical or symlink-aliased nested/identical `workspaceDir` vs `stateDir`.
  - **Deletion semantics**: Defaults fail-safe to `retain` unless `Persistence.Retention == delete`; `DeleteOptions.RetainStorage` explicitly overrides retention (`false` deletes, `true` retains). Deleting removes managed `stateDir` (and managed `workspaceDir` under `BaseDir`) plus `storage-metadata.json`, never deletes user-supplied external `WorkspaceDir` repos, is idempotent on repeat calls, and causes `DurabilityTier` to return `backend.ErrNotFound`.
  - **Zero-secrets & atomic writes**: Metadata is persisted via `AtomicWriteFile` (`write` -> `fsync` -> `close` -> `rename` -> dir `fsync`) and scanned with `ScanZeroSecrets` (rejecting plaintext key/token patterns without echoing secrets in errors, while allowing `kc-ph-*` placeholders). `ZeroSecretsVerified` is `true` when metadata scans clean and no unsafe `expose=env` credential is active.
- **Unresolved risks**:
  - Live `sbx` VM execution and `virtiofs` mount behavior were not executed in this unit/conformance phase (already proven in `W0-P07-persistence.md`; end-to-end local wiring happens in `W3-P05`/`W3-P06`).
  - `EnsureStorage` does not scan arbitrary user files inside `WorkspaceDir` or `StateDir` on every reconcile (only persisted local metadata is scanned automatically; `ScanDirectoryZeroSecrets` is provided for explicit audits).
- **Follow-up phase IDs**:
  - `W3-P05` (Local runtime/storage/network/credential backend composition & `sbx` v3 kit)
  - `W3-P06` (`kubeclaw dev` / `kubeclaw doctor` local CLI integration)
  - `W5-*` (Cross-backend policy & storage parity verification)
