---
id: "W4-P04"
wave: 4
title: "Production storage and snapshot integration"
status: "review"
priority: "critical"
dependencies:
  - "W4-P02"
  - "W0-P07"
agent:
  tier: "reasoning"
  role: "storage-integration-agent"
parallel_group: "prod-state"
ownership:
  read:
    - "internal/backend/kubernetes/storage/**"
  write:
    - "internal/backend/kubernetes/storage/**"
acceptance:
  - "Storage conformance tests pass."
  - "Restore behavior matches documented guarantees."
verification:
  - "go test ./internal/backend/kubernetes/storage/..."
deliverables:
  - "internal/backend/kubernetes/storage/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P04 Production storage and snapshot integration

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production storage and snapshot integration.

## Tasks

1. Implement authoritative durable state separately from runtime activation snapshots.
2. Test restore after actor/worker/node loss.
3. Ensure secrets are not accidentally persisted in snapshots.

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
- [x] Restore behavior matches documented guarantees.

## Verification

```bash
go test ./internal/backend/kubernetes/storage/...
```

## Handoff

- **Changed files**:
  - `internal/backend/kubernetes/storage/constants.go`
  - `internal/backend/kubernetes/storage/types.go`
  - `internal/backend/kubernetes/storage/compiler.go`
  - `internal/backend/kubernetes/storage/scanner.go`
  - `internal/backend/kubernetes/storage/client.go`
  - `internal/backend/kubernetes/storage/backend.go`
  - `internal/backend/kubernetes/storage/storage_test.go`
  - `docs/roadmap/wave-04/W4-P04-production-storage-and-snapshot-integration.md`
- **Exact upstream versions/commits used**:
  - Agent Substrate: `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`), preview `ExternalVolumes` (`ate.dev/v1` `CSIDriverConfig` + SPIFFE mTLS `usePodIdentity: true`) vs GA `durableDir` + `DURABILITY_MODE_SYNCHRONOUS` + `ATESPRSE` v2 + `zstd` snapshot framing (`W0-P07`)
  - OpenClaw: `2026.6.10` (`ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`, state path `/home/node/.openclaw`, `uid=1000`/`gid=1000`)
  - gVisor: `release-20261102.0` (`systrap`, `SandboxClass: gvisor`, `W0-P05` git `2.39.5` uid-1000 subdir ownership invariant)
- **Commands run and results**:
  - `go test -race -count=1 ./internal/backend/kubernetes/storage/...`: **PASS** (`ok github.com/iMerica/kubeclaw/internal/backend/kubernetes/storage 1.949s` — covers ADR-011 4-tier ExternalStorage preference & SyncCheckpoint degraded fallback with `DURABILITY_MODE_SYNCHRONOUS` + bounded checkpoint interval, zero-RPO non-claim assertions, retention `retain`/`delete` + `RetainStorage` fail-safe override + idempotent delete + `ErrNotFound` post-delete + snapshot GC, immutable canonical volumes `workspace`/`openclaw-state`, W0-P05 git-workspace uid-1000 subdir validation, C-03 env-credential vs memory/golden snapshot rejection, C-04/NT-09 `ATESPRSE` 12-byte header + real `zstd -dc` snapshot secret scanner with `ENV`/`HEAP`/`TMP`/`STATE`/golden `OPENCLAW_GATEWAY_TOKEN`/Ed25519 device-key canaries & clean mediated placeholder golden snapshot, C-04 object-store HTTPS+TLS+SSE-KMS/SSE-S3+least-privilege IAM+deletion GC & CSI SPIFFE mTLS fail-closed matrices, actor/worker/node loss & suspended upgrade restore tests via `FakeStorageClient`, `api/v1alpha1` zero-leak scan, and `conformance.RunPortableSuite` full + `Storage`/`OwnershipAndCleanupIntegration` under both `ExternalStorage` and `SyncCheckpoint`)
  - `go vet ./internal/backend/kubernetes/storage/...`: **PASS** (exit `0`)
- **Decisions made**:
  - Modeled ADR-011's 4-tier persistence contract behind a pluggable `StorageCapabilityProbe` + `StorageClient` boundary: Tier 1 (`workspace` -> `/workspace`) and Tier 2 (`openclaw-state` -> `/home/node/.openclaw`) prefer `ExternalStorage` (`VolumeKindExternal` via `CSIDriverConfig` + `StorageClass` + `usePodIdentity: true` SPIFFE mTLS, excluded from snapshots, never rewound on revert) when the cluster probe reports `ExternalVolumes` ready, and fall back to `durableDir` with `DurabilityTierSyncCheckpoint`, `DegradedDurability=true`, mandatory `DURABILITY_MODE_SYNCHRONOUS`, bounded checkpoint interval (`<= 30m`), and explicit crash-window warnings (or fail closed when `RequireExternalStorage=true`). Never claims zero-RPO; snapshots remain strictly activation-only (`ActivationOnly=true`).
  - Reused immutable canonical volume names (`workspace`, `openclaw-state`) and mount paths from `internal/backend/kubernetes/substrate` and enforced `ValidateVolumeCompatibility` across re-Ensure and suspended upgrades (`UpdateActor`). Enforced W0-P05 git-workspace initialization in a uid-1000/gid-1000 subdirectory (`/workspace/repo`, never `/workspace` root).
  - Implemented `SnapshotScanner` for C-04/NT-09: parses and strips the 12-byte `ATESPRSE` v2 header (`ATESPRSE` + LE u32), decompresses via argv-only `exec.CommandContext(ctx, "zstd", "-dc")` with a bounded output cap, scans `manifest.json`, `checkpoint.img*`, `pages.img*`, `fs/*`, and `rootfs/*` for explicit canaries, provider secrets, and golden-snapshot `OPENCLAW_GATEWAY_TOKEN`/device private keys while permitting non-secret `kc-ph-*` placeholders and never emitting raw secret values in findings/errors.
  - Enforced fail-closed C-04 `ObjectStoreConfig` validation (HTTPS endpoint, TLS without `InsecureSkipVerify`, SSE-KMS with key ID or SSE-S3, least-privilege IAM with scoped prefix/non-wildcard actions/public access blocked, and bounded deletion GC + multipart abort) whenever `ExternalStorage`, `SyncCheckpoint`, or snapshots are used.
- **Unresolved risks**:
  - Concrete Kubernetes/gRPC `StorageCapabilityProbe` and `StorageClient` wiring against a live `kind-substrate` or GKE CSI cluster (`ate.dev/v1` `CSIDriverConfig`, `ate-api-server` `--preview=ExternalVolumes`, and live S3/SigV4 object fetch for `SnapshotScanner`) remains to be integrated in `W4-P10`.
  - Live `ExecZstdDecompressor` relies on `zstd` binary availability on the scanner host (or an injected pure-Go `ZstdDecompressor` if desired later).
- **Follow-up phase IDs**:
  - `W4-P10`, `W5-P06`
