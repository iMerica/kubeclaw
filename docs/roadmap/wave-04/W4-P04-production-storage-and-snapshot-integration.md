---
id: "W4-P04"
wave: 4
title: "Production storage and snapshot integration"
status: "complete"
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
- [x] Revision 3: re-review B1 and N1-N4 addressed with negative tests.
- [x] Revision 2: all Board #74 (`rev-w4-p04`) blocking findings 1-5 and the 3 non-blocking items addressed with negative tests.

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

## Revision 2

Addresses Board #74 from `rev-w4-p04` (`docs/roadmap/evidence/W3-W4-open-review-findings.md`). New tests live in `internal/backend/kubernetes/storage/revision2_test.go`, one subtest per reviewer payload.

| Finding | Fix | Test |
|---------|-----|------|
| 1 (placeholder blinds rule) | `scanner.go`: `firstNonPlaceholderMatch` iterates `FindAllSubmatchIndex(plain, -1)` and skips only placeholder captures; used for provider, golden, and `containsSecretValue` rules | `TestRev2Finding1PlaceholderDoesNotBlindRule/*` |
| 2a (quoted gateway token) | Gateway env regex accepts optional `\`, `"`, `'`, or backtick before the value | `TestRev2Finding2ScannerFalseNegatives/quoted_gateway_token` |
| 2b (encoded canaries, split chunks) | `buildCanaryNeedles`: raw, base64 std and url at all 3 byte alignments, hex lower/upper; `SecretFinding.Encoding` added. Chunked artifacts (`x.0`, `x.1.zstd`, `x.part2`) are stitched in index order and only boundary-spanning matches are reported as `<base> (chunks)` | `.../encoded_canaries/*`, `.../canary_split_across_chunks`, `.../provider_secret_split_across_compressed_chunks` |
| 2c (raw zstd) | `decodeArtifact` decompresses on ATESPRSE header, zstd frame or skippable-frame magic, or `.zstd`/`.zst` extension (fail closed on bad payload); nested zstd up to 3 layers | `.../raw_zstd_magic_without_extension`, `.../.zst_extension*`, `.../nested_zstd` |
| 2d (size caps, bombs) | `ScanOptions.MaxRawArtifactBytes` (default 64 MiB) and `MaxTotalDecompressedBytes` (default 256 MiB); each artifact gets `min(per-artifact cap, remaining bundle budget)`, re-checked after decompression so a decompressor ignoring the limit is still capped | `.../raw_artifact_size_cap`, `.../raw_uncompressed_artifacts_count_toward_bundle_cap`, `.../zstd_bomb_exceeds_MaxDecompressedBytes`, `.../bundle-level_bomb_exceeds_MaxTotalDecompressedBytes`, `.../decompressor_ignoring_limit_is_still_capped` |
| 3 (unbounded checkpoint interval) | `ValidateCheckpointPolicy` fails closed when `MaxCheckpointInterval <= 0` or `> 30m`; unset config still defaults to 30m in `resolveCheckpointPolicy` | `TestRev2Finding3CheckpointIntervalHardCap/*` (365d/30d payload, 31m, 0, negative, `New` rejection, 30m boundary) |
| 4 (manifest gaps) | Any `manifest.json` or `.../manifest.json` artifact is parsed; every manifest (incl. `bundle.Manifest`) is verified for `snapshotFiles` and `dataSnapshotFiles`, resolved relative to the manifest dir, with `.zstd`/`.zst` variants; zero declarations for a non-empty snapshot and traversal paths fail closed | `TestRev2Finding4ManifestCompleteness/*` |
| 5a (empty fidelity) | `EffectiveSnapshotFidelity` maps `""` and `SNAPSHOT_FIDELITY_UNSPECIFIED` to MEMORY (C-03 most dangerous default) in `SnapshotPolicy.Enabled`, `resolveSnapshotPolicy`, C-03 env check, and `FakeStorageClient`; `ValidateCompiledStorageSpec` rejects non-explicit fidelity and golden+NONE | `TestRev2Finding5aEmptyFidelityC03/*` (`empty`, `SNAPSHOT_FIDELITY_UNSPECIFIED`, `IsolationStrict`, `UnsafeAllowEnv=false`, fake client) |
| 5b (ObjectStore hardening) | Endpoint userinfo/query/fragment rejected; `validateObjectKeyPrefix` rejects `*`, `?`, `\`, leading `/`, `./`, `.`/`..` segments, `//`, control chars on both `IAM.AllowedPrefix` and `Prefix`; `Prefix` must equal or nest under `AllowedPrefix` on a segment boundary; actions limited to a least-privilege S3 object allowlist (admin actions such as `s3:PutBucketPolicy`, `s3:DeleteBucket`, `s3:PutBucketPublicAccessBlock` rejected) | `TestRev2Finding5bObjectStoreHardening/*` |
| NB1 (Capabilities) | `Capabilities` reports `SupportsPersistence=false`, tier `Ephemeral` when `RequireExternalStorage` is set without ExternalVolumes, or when the object store is unavailable/unconfigured; `SupportsSnapshots` requires a usable object store | `TestRev2NonBlocking/Capabilities_with_RequireExternalStorage_and_no_ExternalVolumes`, `.../ObjectStoreAvailable=false` |
| NB2 (coercion) | `resolveExternalStorageConfig` returns `ErrPolicyViolation` when configured with `ExcludedFromSnapshots=false` or `RewoundOnRevert=true` | `TestRev2NonBlocking/configured_ExternalStorage_is_not_coerced/*` |
| NB3 (ObjectStoreAvailable unused) | `Compile` fails closed with `ErrCapabilityUnsupported` when an object store is required and the probe reports it unavailable | `TestRev2NonBlocking/ObjectStoreAvailable=false` |

- **Changed files (Revision 2)**: `scanner.go`, `constants.go`, `types.go`, `compiler.go`, `backend.go`, `client.go`, `revision2_test.go` (new) under `internal/backend/kubernetes/storage/`, plus this phase doc.
- **Commands run and results**:
  - `go build ./internal/backend/kubernetes/storage/...`: PASS
  - `go vet ./internal/backend/kubernetes/storage/...`: PASS
  - `go test -race -count=1 ./internal/backend/kubernetes/storage/...`: PASS (`ok ... storage 9.241s`; 77 Rev2 subtests pass)
- **Behavior changes**: `Config.ExternalStorageConfigured=true` now requires explicit `ExcludedFromSnapshots=true`; `SNAPSHOT_FIDELITY_UNSPECIFIED` in `Config` now resolves to MEMORY instead of erroring; IAM actions outside the allowlist are rejected; `ObjectStore.Prefix` is mandatory and scoped.
- **Unresolved risks**:
  - Chunk detection relies on numeric suffix naming (`.N`, `.partN`); Agent Substrate v1.0.1 evidence (W0-P07) shows no chunked objects, so real chunk naming must be confirmed during `W4-P10` live wiring. A zstd stream split across chunk objects (later chunks lacking a frame header) fails closed rather than being reassembled.
  - Encoded-canary detection covers base64 (std/url) and hex; other encodings (UTF-16, gzip inside the image, URL-encoding) are not decoded.
  - Regex rules are not applied to decoded base64/hex content; only explicit canaries get encoded variants.

## November 26 resumption

The scanner now resolves each artifact relative to the declaring manifest and distinguishes exact compressed filenames. Scan errors leave Clean false, including when the aggregate budget is exhausted after successful partial processing. The independent scanner review passed. The package's portable conformance and race tests passed with `go test -race -count=1 ./internal/backend/kubernetes/storage/...`. Live restore and retention evidence belongs to W4-P10.

## Revision 3

Addresses the W4-P04 re-review (B1 blocking, N1-N4 non-blocking). Tests are in `internal/backend/kubernetes/storage/revision3_test.go`; zstd-dependent tests skip only when the `zstd` binary is absent.

| Finding | Fix | Test |
|---------|-----|------|
| B1 (skippable frames hide content from `zstd -dc`) | `validateZstdFrames` walks every encoded layer frame by frame (RFC 8878 header, blocks, checksum) before decompression and fails closed on any skippable frame (`0x184D2A5?`), reserved block type, truncation, or non-frame trailing data. `decodeArtifact` also returns every encoded layer (stored payload plus intermediates) and `ScanBundle` scans their raw bytes, adding findings tagged `<format>/encoded-layer-N` for rules not already hit in the final plaintext | `TestRev3B1SkippableFramesFailClosed/{a,b,c,d,e,f}` (reviewer payloads a-d, plus ATESPRSE-framed and trailing raw data), `.../multi-frame_zstd_stream_accepted_and_second_frame_scanned`, `.../validateZstdFrames_accepts_real_zstd_output` |
| N1 (OpenClaw config forms) | New golden rules: `shared-openclaw-gateway-auth-token-json` (`"auth":{..."token":"..."}`, plain or escaped JSON), `shared-openclaw-gateway-token-yaml` (`OPENCLAW_GATEWAY_TOKEN: x`), `shared-openclaw-gateway-token-k8s-env` (`name:`/`value:` env list) | `TestRev3N1GatewayTokenConfigForms/*` |
| N2 (leading `\b`) | Removed leading `\b` (and trailing `\b` on AKIA) from prefixed provider key rules | `TestRev3N2PrefixedKeysWithoutWordBoundary/*` (incl. `\x00\x00Psk-ant-api03-...`) |
| N3 (placeholder prefix-only) | `isPlaceholder` requires an allowed prefix followed by exactly `[0-9]{4}`, `[A-Za-z0-9]{16}`, or `substrate-placeholder-[0-9]{3}` (W0-P03/P07/P11 observed formats); used for rule skips, placeholder hits, and `containsSecretValue` | `TestRev3N3PlaceholderFormatValidated/*` |
| N4 (manifest key collisions) | `DecodeSnapshotManifestStrict` streams top-level tokens and rejects unknown keys, case-variant keys, duplicates, non-object input, and trailing data before unmarshalling. `SnapshotManifest` gains `assets` and `actorTemplateAtespace` to match the W0-P07 observed manifest | `TestRev3N4ManifestStrictDecode/*` |

- **Changed files (Revision 3)**: `scanner.go`, `revision2_test.go` (placeholder fixtures switched from invalid `kc-ph-000000000000` to `kc-ph-0oEGz8zu1qahYyS3`; the misbehaving-decompressor fixture is now a real zstd frame), `revision3_test.go` (new), this phase doc.
- **Commands run and results**:
  - `go build ./internal/backend/kubernetes/storage/...`: PASS
  - `go vet ./internal/backend/kubernetes/storage/...`: PASS
  - `go test -race -count=1 ./internal/backend/kubernetes/storage/...`: PASS (`ok ... storage 8.704s`; 38 Rev3 tests/subtests pass, 0 skipped)
- **W4-P10 alignment item**: storage resolves empty/`SNAPSHOT_FIDELITY_UNSPECIFIED` fidelity to MEMORY unconditionally, while `internal/backend/kubernetes/substrate/backend.go:260-265` resolves unspecified fidelity with `GoldenSnapshots=false` to NONE. Storage is stricter. Substrate was not edited (outside ownership); reconcile when wiring the two backends in `W4-P10`.
- **Unresolved risks**:
  - Placeholders are matched by format, so a real secret that happens to be exactly `kc-ph-` plus 16 alphanumerics is indistinguishable from an sbx placeholder.
  - The zstd frame walker rejects any skippable frame, including legitimate metadata frames; Agent Substrate v1.0.1 artifacts are not known to emit them, but this must be confirmed on live objects in `W4-P10`.
  - Dropping `\b` on the generic `sk-[a-z0-9]{16,}` rule may raise false positives (for example `task-` followed by 16+ alphanumerics); these fail closed.


## Orchestrator acceptance (2026-11-26)

Independent security re-review of Revision 3: **PASS** (zstd 1.5.7 payloads a-d and variants fail closed; N1-N4 verified). Status set to `complete`.

Carried to W4-P10 (non-blocking):
- Confirm live Agent Substrate snapshot objects contain no zstd skippable or seekable seek-table frames (all skippable frames are currently rejected; availability risk only).
- zstd frames embedded at a non-zero offset inside plaintext are not unwrapped (falls under the documented "other encodings" residual).
- Bearer capture class stops at `+`, `/`, `=`; `Bearer kc-ph-0000/<real>` hides the tail.
- Intermediate decode layers are not counted toward `MaxTotalDecompressedBytes` (bounded, about 3x).
- Align unspecified-fidelity resolution with `substrate/backend.go:260-265`.
