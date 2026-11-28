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

## Revision 4 (W4-P10 prerequisite)

Finding (carried item): storage resolved empty/UNSPECIFIED fidelity to MEMORY unconditionally, while `substrate/backend.go:260-265` resolves it to NONE when `GoldenSnapshots` is explicitly false.

- Fix: `storage/types.go` `ResolveConfigSnapshotFidelity(f, goldenSnapshots *bool)` mirrors substrate exactly; `storage/compiler.go` `resolveSnapshotPolicy` uses it. `EffectiveSnapshotFidelity` (no golden context; hand-built policies, fake client, C-03 env check) stays fail-closed to MEMORY.
- Tests: `storage/fidelity_alignment_test.go` `TestSnapshotFidelityAlignsWithSubstrate`: all 6 fidelities x golden {nil,true,false}; asserts equality with the substrate rule and with observable `substrate.New(...).Capabilities().Storage.SupportsSnapshots` vs `SnapshotPolicy.Enabled()`. `TestRev2Finding5aEmptyFidelityC03` updated: golden unset still rejects env creds (negative kept); golden=false now compiles to NONE/disabled, matching substrate.
- Verify: `go build`, `go vet`, `go test -race -count=1 ./internal/backend/kubernetes/storage/...` PASS.

Live checks W4-P10 must run (in addition to the Orchestrator acceptance carry items above):
1. Deploy with empty fidelity + `GoldenSnapshots` unset: ActorTemplate shows MEMORY + golden; `expose: env` workloads are refused by both storage and substrate.
2. Deploy with empty fidelity + `GoldenSnapshots=false`: ActorTemplate fidelity NONE, no golden snapshot objects written to the object store.
3. Suspend/resume a workload; inspect the resulting snapshot objects in the S3-compatible store for zero plaintext secrets and for any zstd skippable/seekable frames (availability risk if present).
4. Kill the object store mid-checkpoint; confirm fail-closed status and recovery once reachable.
5. Verify git workspace subdir ownership (uid 1000) inside a live gVisor pod after resume.

## Orchestrator acceptance, Revision 4 (2026-11-27)

Independent review: **PASS**. Status set to `complete`.

Carried to W4-P10 (non-blocking):
- Add an end-to-end positive control: `EnsureStorage` with `expose: env` accepted when fidelity is empty and GoldenSnapshots=false.
- `Checkpoint` does not reject calls when snapshots are disabled (pre-existing).
- The storage test copies substrate's resolver instead of calling it; drift between MEMORY and VOLUMES would go unnoticed.

## Revision 5 (W4-P10 blocker)

Owner follow-up for W4-P10 B2 and F7. Status: `review`.

| # | Fix | Test |
|---|-----|------|
| B2 live client | `ateapi_client.go` `GRPCStorageClient` (ateapi `Control` over TLS with explicit `RootCAs`, pinned `ServerName`, per-RPC SA bearer token that requires transport security; errors keep only gRPC codes; recursive unknown-field rejection on every Actor/Suspend/Revert response). `SyncCheckpoint` = `SuspendActor(DURABILITY_MODE_SYNCHRONOUS)` and requires a COMPLETED actor-owned snapshot; `RevertToCheckpoint` = `RevertActor` (must return SUSPENDED); `GetSnapshotBundle` reads the latest COMPLETED snapshot's `s3://` URI (bucket and scope prefix enforced, traversal rejected) from the object store, bounded count and bytes; `PurgeSnapshots` refuses a live Actor (ErrConflict) and returns 0 when the Actor is gone (Substrate GCs). `EnsureStorage` validates the plan, refuses crashed/deleting Actors and records the plan in-process (volumes live on the substrate-owned ActorTemplate). Stubs imported from `internal/backend/kubernetes/internal/ateapiv1`; the dial helper is a local copy (no shared `ateapiconn` exists). | `TestRevB2_GRPCStorageClientConstructionFailsClosed`, `...TransportAndAuthFailClosed` (untrusted CA, server-name mismatch, wrong/empty/newline token, token-source error, resolver error, server message dropped), `...RoundTrip`, `...RejectsUnmodelledResponses` (14 payloads) |
| B2 object store | `objectstore.go` `S3ObjectStoreClient`: SigV4 path-style, HTTPS only (constructor runs `ValidateObjectStoreConfig`), explicit roots, pinned server name, no proxy, redirects never followed, keys confined to the scope prefix, listing pages and object sizes bounded, errors keep only HTTP status. Credentials by reference (`SecretRefCredentialSource`, Secret namespace/name/keys) and redacted in `fmt`. | `TestRevB2_S3ClientFailsClosed` (13 subtests), `TestRevB2_SigV4Canonicalization` (AWS documented signing key) |
| B2 probe | `live_probe.go` `LiveCapabilityProbe`: reads `ate-api-server` args for `--preview` (exact `ExternalVolumes` token), `ate.dev/v1` CSIDriverConfigs (exactly one, TLS + `usePodIdentity`), exactly one StorageClass whose provisioner matches, node CSI socket only via an injected verifier, object store via `HeadBucket`. API read failures are errors; any gap leaves the capability false, so live paths use durableDir (SyncCheckpoint). | `TestRevB2_LiveCapabilityProbe` (7 gap cases, API errors, backend fails closed without object store); `TestRevB2_LiveKindReadOnly` (env-gated) |
| F7 / ADR-016.1 | Matches substrate: empty/UNSPECIFIED -> MEMORY regardless of GoldenSnapshots; `GoldenSnapshots=false` only disables the golden snapshot; NONE -> `ErrCapabilityUnsupported` in `resolveSnapshotPolicy` and `ValidateCompiledStorageSpec`; `expose: env` (and `IncompatibleWithMemorySnapshot`) always `ErrCapabilityUnsupported` on Kubernetes. `KubernetesWireSnapshotFidelity` refuses NONE/empty/UNSPECIFIED; the live client checks it before any RPC. | `TestRevF7_EnvRefusedRegardlessOfFidelity` (5 fidelities x 3 golden, dry-run too), `TestRevF7_NoneNeverReachesWire`, `TestRevF7_CompiledSpecRejectsNone`; updated `TestSnapshotFidelityAlignsWithSubstrate` (accept/reject must match substrate.New), `TestRev2Finding5aEmptyFidelityC03`, `TestC03EnvCredentialsForbiddenWithMemoryAndGoldenSnapshots` |

Changed files: `storage/{ateapi_client.go, objectstore.go, live_probe.go, revision5_test.go, live_kind_test.go}` (new), `compiler.go`, `types.go`, `fidelity_alignment_test.go`, `revision2_test.go`, `storage_test.go`, this doc.

Commands:
- `go build`, `go vet` on `./internal/backend/kubernetes/storage/...`: PASS
- `go test -race -count=1 ./internal/backend/kubernetes/storage/...`: PASS
- `go test ./internal/conformance/...`: PASS
- `KUBECLAW_LIVE_KIND=1 go test -run TestRevB2_LiveKindReadOnly`: PASS (kind-substrate: preview gate off, external not ready, object store unavailable; ateapi read part skipped because `KUBECLAW_ATEAPI_*` were not set)

Residual risks:
- kind-substrate rustfs is plaintext HTTP on 9000, so the HTTPS-only object store client reports it unavailable, and storage fails closed there. A TLS endpoint is needed to scan snapshots live with this client.
- SigV4 has been checked against the AWS key-derivation vector and the fake server only, not against rustfs.
- Storage records are in-process and are lost on controller restart (GetStorage then returns NotFound). The durable volumes live on the ActorTemplate.
- `SyncCheckpoint` suspends the Actor, and the runtime must resume it.
- The portable conformance `StatusRollup` case still expects `expose: env` to be accepted on Kubernetes. It is skipped in the storage adapter, and the conformance owner must make it target-aware.
- The node CSI socket cannot be seen through the K8s API. ExternalVolumes needs an injected verifier.

## Revision 6 (review fixes)

| # | Finding | Fix | Test |
|---|---------|-----|------|
| 2 | `snapshotPrefixFromURI` accepted a key equal to the scope prefix, so a bundle could list every workload's snapshots | The key must now lie strictly below `<scope>/atespaces/<atespace>/actors/<uid>/snapshots/` (scope `atespaces` is not repeated), bound to the live Actor's atespace and UID; the name is required and checked for path characters. | `TestW4P04Rev6_SnapshotURIBoundToActor` (reviewer scope prefix, trailing slash, atespace root, other atespace, other UID, actor root, snapshots root, unbound identities) |
| 6c | Bearer validation alignment | Storage and substrate both reject tokens containing CR, LF, tab or space. | substrate `TestW4P02Rev3_BearerTokenRejectsWhitespace` |

Verification: `go build`, `go vet`, `go test -race -count=1` on `./internal/backend/kubernetes/storage/...` pass; `go test ./internal/conformance/...` and `go build ./...` pass.
