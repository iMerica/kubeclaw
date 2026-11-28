---
id: "W4-P02"
wave: 4
title: "Agent Substrate RuntimeBackend"
status: "complete"
priority: "critical"
dependencies:
  - "W4-P01"
  - "W2-P02"
agent:
  tier: "reasoning"
  role: "substrate-backend-agent"
parallel_group: "prod-runtime"
ownership:
  read:
    - "internal/backend/kubernetes/substrate/**"
  write:
    - "internal/backend/kubernetes/substrate/**"
acceptance:
  - "Runtime conformance tests pass."
  - "No Agent Substrate type appears in public API package."
verification:
  - "go test ./internal/backend/kubernetes/substrate/..."
deliverables:
  - "internal/backend/kubernetes/substrate/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P02 Agent Substrate RuntimeBackend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Agent Substrate RuntimeBackend.

## Tasks

1. Implement runtime lifecycle from KubeClaw intent to Agent Substrate resources.
2. Hide Actor/ActorTemplate/WorkerPool topology.
3. Map status back to KubeClaw conditions.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Runtime conformance tests pass.
- [x] No Agent Substrate type appears in public API package.

## Verification

```bash
go test ./internal/backend/kubernetes/substrate/...
```

## Handoff

- **Changed files**:
  - `internal/backend/kubernetes/substrate/constants.go`
  - `internal/backend/kubernetes/substrate/types.go`
  - `internal/backend/kubernetes/substrate/client.go`
  - `internal/backend/kubernetes/substrate/compiler.go`
  - `internal/backend/kubernetes/substrate/backend.go`
  - `internal/backend/kubernetes/substrate/substrate_test.go`
  - `docs/roadmap/wave-04/W4-P02-agent-substrate-runtimebackend.md`
- **Exact upstream versions/commits/digests used**:
  - Agent Substrate: `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`), APIs `ate.dev/v1` (`WorkerPool`, `SandboxConfig`) + `ateapi/v1` (`Atespace`, `ActorTemplate`, `Actor`, `SuspendActor`, `ResumeActor`, `UpdateActor`, `DeleteActor`), directly without `kagent` (`ADR-007`)
  - OpenClaw: `2026.6.10` (`ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`, WS `protocol: 4`, `device-ed25519`)
  - `ateworker-gvisor`: `ghcr.io/agent-substrate/substrate/ateworker-gvisor:v1.0.1@sha256:fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a`
  - gVisor: `release-20261102.0` (`systrap`, `SandboxConfig` `gvisor-default`, `SandboxClass: gvisor`)
- **Commands run and results**:
  - `go test -race -count=1 ./internal/backend/kubernetes/substrate/...`: **PASS** (`ok github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate 1.444s` — covers `NT-01` fail-closed preflight & dynamic `Capabilities(ctx)`, `C-06` `+256 MiB` WorkerPool memory padding + non-root `1000:1000` Actor spec + per-tenant WorkerPool isolation with deterministic SHA-256 truncation/sanitization collision guards + `FakeSubstrateClient` `64 MiB` `AssignWorker` trap, `C-04`/`NT-09` zero `OPENCLAW_GATEWAY_TOKEN`/device keys in golden `ActorTemplate` env + strict SPIFFE mTLS validation & revocation propagation across immutable template revisions + hardened `openclaw.json`, `C-03` `expose: env` & `IncompatibleWithMemorySnapshot` memory/empty-fidelity/golden snapshot rejection + fidelity enum validation, `C-10` digest pinning, `ADR-006`/`ADR-011` synchronous `Suspend`/`Resume` and `SuspendActor --mode=sync -> UpdateActor -> ResumeActor` immutable-volume upgrade flow, post-restart `Delete` discovery via `ListActorTemplates` + idempotency, backend-neutral status mapping & `api/v1alpha1` zero-leak scan, and `conformance.RunPortableSuite` compatibility)
  - `go vet ./internal/backend/kubernetes/substrate/...`: **PASS** (exit `0`)
  - `git diff --check`: **PASS** (exit `0`)
- **Decisions made**:
  - Modeled Agent Substrate `v1.0.1` (`ate.dev/v1` + `ateapi/v1`) behind a pluggable `SubstrateClient` interface (`EnsureAtespace`/`DeleteAtespace`, `EnsureWorkerPool`/`DeleteWorkerPool`, `EnsureActorTemplate`/`ListActorTemplates`/`DeleteActorTemplate`, `GetActor`/`EnsureActor`/`UpdateActor`/`SuspendActor`/`ResumeActor`/`DeleteActor`) with an in-memory `FakeSubstrateClient` enforcing real Substrate invariants (`@sha256:` image pinning, immutable `ActorTemplate` conflict detection, `64 MiB` `AssignWorker` memory overhead, suspended-only `UpdateActor` with immutable logical volume names/paths/kinds and SPIFFE allowlist propagation, and non-empty `Atespace` deletion protection).
  - Delegated `Preflight(ctx)` directly to W4-P01 `bootstrap.PreflightChecker` and dynamically derived `Capabilities(ctx)` (`VerifiedSandboxRuntime`, `CNIEnforced`, `DefaultDeny`, `SupportsSnapshots`, `DurabilityTier`, `SupportsIdleSuspend`) from live preflight checks without hardcoding security booleans.
  - Enforced `+256 MiB` (`268435456` bytes) minimum WorkerPool memory headroom above Actor `resources.limits.memoryBytes`, per-tenant WorkerPool namespace isolation (`kubeclaw-workers-<tenant>` with deterministic 10-hex SHA-256 suffixing on truncation/sanitization and collision-free `Atespace` hashing), hardened non-root `1000:1000` / `allowPrivilegeEscalation: false` / `readOnlyRootFilesystem: true` / `capabilities.drop: [ALL]` Actor container specs, and `SandboxClass: gvisor` fail-closed (`C-06`).
  - Kept golden `ActorTemplate` env/args/labels/annotations strictly free of `OPENCLAW_GATEWAY_TOKEN`, device keys, and secret literals (`C-04` / `NT-09`), attaching unique per-actor gateway auth IDs + strict `atenet-router` SPIFFE mTLS validation (rejecting `.`/`..` segments and invalid trust-domain labels), hashing all immutable template inputs into revision names, propagating `IngressAllowedSPIFFEIDs` through `UpdateActor`, and rendering hardened `openclaw.json` via `internal/openclaw.Render`.
  - Rejected `expose: env` and `IncompatibleWithMemorySnapshot` credentials fail-closed unless `PreferredFidelity == SNAPSHOT_FIDELITY_NONE && !GoldenSnapshot` (disallowing empty/unspecified fidelity and validating `SnapshotFidelity` enum values, `C-03`), surfacing `CredentialsMediated=False` (`UnsafeEnvCredentialsActive`) when active.
  - Mapped `scale.minReady` and `scale.idleSuspend` cleanly (`ADR-006`), executing `DURABILITY_MODE_SYNCHRONOUS` on `Suspend` and upgrades (`SuspendActor --mode=sync -> UpdateActor -> ResumeActor`) while preserving immutable canonical volume names (`workspace`, `openclaw-state`) (`ADR-011`), cleaning up all discovered template revisions on post-restart `Delete` without swallowing `DeleteAtespace` conflicts, and returning backend-neutral `RuntimeStatus` / `metav1.Condition` honoring configured `GatewayPort`.
- **Unresolved risks**:
  - Concrete gRPC/Kubernetes transport implementation of `SubstrateClient` against a live `kind-substrate` or GKE Dataplane V2 cluster (`ate-api-server` `substrate.ateapi.v1.Control` + `ate.dev/v1` `WorkerPool` dynamic client) and live `ATESPRSE+zstd` S3 snapshot decompression (`NT-09`) remain to be wired and executed in `W4-P04` / `W4-P10`.
  - Per-actor runtime secret delivery mechanism (`TokenDeliveryModePerActorRuntime`) relies on `W4-P07` credential backend / runtime injection wiring on live clusters.
- **Follow-up phase IDs**:
  - `W4-P04`, `W4-P05`, `W4-P06`, `W4-P07`, `W4-P10`

## Revision 2 (W4-P10 blocker)

Reopened by owner follow-up for W4-P10 live-gate blockers B1 (no live `SubstrateClient`) and F7 (ateapi v1.0.1 rejects `SNAPSHOT_FIDELITY_NONE`). Status: `review`.

### A. ateapi stubs moved

`internal/backend/kubernetes/network/internal/ateapiv1` moved to `internal/backend/kubernetes/internal/ateapiv1` so network and substrate can both import it. `ateapi.pb.go`, `ateapi_grpc.pb.go`, `ateapi.proto` and `LICENSE` are byte-identical (SHA-256 unchanged from W4-P06 Revision 6: `3763c179...59dd`, `6ec82ad4...c9545`, `ee882967...3f9e`, `cfc7749b...d30`). Only the importer note in `doc.go` changed (now `bc8cb588...6272`). Network changed import paths only (`ateapi_client.go`, `ateapi_client_test.go`, `ateapi_live_test.go`, `revision7_test.go`).

No shared `ateapiconn` package: network would have had to change more than imports to adopt it. The TLS, bearer and unknown-field helpers are duplicated in `substrate/ateapi_client.go` (about 80 lines).

### B. Live SubstrateClient (B1)

`substrate/ateapi_client.go`: `GRPCSubstrateClient` implements `SubstrateClient`.

- Transport: same rules as `network.GRPCEgressPolicyClient`. Explicit `RootCAs`, `ServerName` (`api.ate-system.svc`), TLS 1.2+, per-RPC bearer token that requires transport security, empty or CR/LF tokens never sent. There is no plaintext or insecure path. Missing config fails in the constructor with `ErrBackendUnavailable`.
- Errors keep only the gRPC code (or Kubernetes reason). They use the same code mapping as network, under `ComponentRuntime`.
- Every decoded response goes through a recursive unknown-field check (`Atespace`, `ActorTemplate`, `Actor`, `SuspendActorResponse`, `ResumeActorResponse`, `ListActorTemplatesResponse`).
- Atespace: Get, then Create on NotFound. A pending delete is a conflict.
- WorkerPool: `ate.dev/v1` CRD through a Kubernetes `dynamic.Interface` (ateapi has no WorkerPool). It creates the worker Namespace when missing, then creates or updates the pool. gVisor is the only sandbox class and the worker image must be digest pinned. `ResolvedSandboxClasses` comes only from `status.sandboxClasses` entries whose `Resolved` condition is `True`.
- ActorTemplate: compiled to proto with fidelity VOLUMES/ROOTFS/MEMORY and `GOLDEN_SNAPSHOT_MODE_ENABLED/DISABLED`. The client refuses NONE, UNSPECIFIED, empty and unknown fidelities before any RPC. The client also refuses runc, tag-only images, root or `runAsNonRoot=false`, privilege escalation, missing `drop: [ALL]` and read-only mounts. Templates are immutable: if a same-name template exists with a different spec (`proto.Equal` on spec), the result is `ErrConflict`.
- Actor: Create (or Get on AlreadyExists), Get, Suspend (default synchronous), Resume, Delete, and Update. Update runs only when the Actor is suspended, with `uid`/`version` preconditions, and the current and target template volumes must be identical. A read is refused when the Actor's template is in another atespace, when it has a `source_tag`, a name mismatch, no status or an unknown state. CRASHED maps to `Failed`; REVERTING maps to `Suspending`.
- ateapi does not carry labels, annotations, generation, OpenClaw config or ingress auth. The client echoes those fields from the request and keeps them in a per-process side table. After a restart, GetActor rebuilds the template name, state, worker assignment and volumes from the server. `Backend.Ensure` then decides upgrades by template name alone, because that name already hashes generation, config SHA and SPIFFE IDs. This prevents a spurious suspend and update on restart.

### C. F7 / ADR-016.1

- `normalizeAndValidateConfig`: `PreferredSnapshotFidelity=SNAPSHOT_FIDELITY_NONE` now returns `ErrCapabilityUnsupported`. An empty fidelity always defaults to MEMORY. `GoldenSnapshots=false` only disables the golden snapshot.
- `validateEnvCredentialSnapshotPolicy`: under strict isolation or without the opt-in, the result stays `ErrPolicyViolation`. Any other `expose: env` or `IncompatibleWithMemorySnapshot` credential now returns `ErrCapabilityUnsupported`, whatever the config.
- `ValidateActorTemplateSecurity`: env credentials are always refused, and NONE, empty or UNSPECIFIED fidelity is refused even without env credentials.
- `Compile` no longer downgrades fidelity to NONE.
- `Capabilities`: `SupportedExposeModes` is `[mediated, gateway]` and `SupportsSnapshots` is always true.

### Findings map

| # | Finding | Fix | Test |
|---|---------|-----|------|
| B1 | No live `SubstrateClient` | `GRPCSubstrateClient` (gRPC + dynamic WorkerPool) | `TestW4P02Rev2_GRPCSubstrateClientRoundTrip`, `TestW4P02Rev2_BackendOverGRPCClientAndRestart`, `TestW4P02Rev2_GRPCSubstrateClientConstructionFailsClosed`, `TestW4P02Rev2_GRPCSubstrateClientTransportAndAuthFailClosed` (untrusted CA, server-name mismatch, wrong, empty and CR/LF token, token-source error), `TestW4P02Rev2_GRPCSubstrateClientErrorsOmitServerMessages`, `TestW4P02Rev2_GRPCSubstrateClientUnknownFieldsRejectedAtAnyDepth` (7 paths), `TestW4P02Rev2_GRPCSubstrateClientRefusesUnsafeOrForeignSpecs` (immutable conflict, security context, runc, foreign Actor, volume changes), `TestW4P02Rev2_LiveKindSubstrateReadOnly` |
| F7 | NONE compiled onto the wire | Client refuses NONE/UNSPECIFIED before any RPC; config and template validation refuse NONE | `TestW4P02Rev2_F7FidelityNoneNeverOnTheWire` (0 template RPCs), `TestC03MemoryAndGoldenSnapshotRejectionWithExposeEnv`, `TestSecurityReviewRegressions/Finding2_*` |
| ADR-016.1 | `expose: env` is a capability error on Kubernetes | See C | `TestC03MemoryAndGoldenSnapshotRejectionWithExposeEnv` (NONE refused for every golden value, env refused for every valid fidelity with golden off and makes 0 client calls; capabilities never list env), `Finding2_*` (IncompatibleWithMemorySnapshot refused) |

The portable conformance run (`TestConformancePortableSuiteIntegration/FullPortableSuite_IdleSuspendDisabled`) now uses the default MEMORY config and skips only `StatusRollup`, whose `expose: env` subcase is the ADR-016.1 capability error.

### Commands (Revision 2)

- `go build ./...`: PASS
- `go vet` on `./internal/backend/kubernetes/substrate/... ./internal/backend/kubernetes/network/... ./internal/backend/kubernetes/internal/...`: PASS
- `go test -race -count=1` on the same trees: network PASS. Substrate: every test passes except `TestC04ZeroSharedSecretsInGoldenTemplatesNT09AndHardenedOpenClawConfig`. That test asserts gateway `Protocol=4` and auth `device-ed25519`, but the renderer currently emits `Auth.Mode=token`, `Protocol=0`. The cause is the in-progress edit of `internal/openclaw` by another agent, not this revision.
- `go test ./internal/conformance/...`: PASS
- Live, read-only (`kind-substrate`, port-forward `deploy/ate-api-server 18443:443`, `servicedns.podcert.ate.dev:identity:primary-bundle`, `ate-client` token with audience `api.ate-system.svc`): `KUBECLAW_LIVE_KIND=1 ... go test -run TestW4P02Rev2_LiveKindSubstrateReadOnly`: PASS (`atespaces=0 readableActors=0`). TLS and auth succeeded. No objects were written; the TokenRequest was the only write.

### Residual risks (Revision 2)

- ateapi v1.0.1 `SecurityContext` carries capabilities only. `runAsUser/runAsGroup 1000`, `readOnlyRootFilesystem` and `allowPrivilegeEscalation=false` cannot be sent. Non-root rests on the digest-pinned image `USER` (uid 1000, observed live in W4-P10) plus gVisor, and the read-only root filesystem is not enforced. This is the same upstream gap as ADR-016 item 2.
- The OpenClaw config (`OpenClawConfigJSON`) and the per-actor auth ID are not delivered by ateapi. They need a runtime delivery path (W4-P07 or W4-P10 wiring).
- `VolumeKindExternal` maps to `ExternalVolumeSource` with `storage_class_name = CSIDriverConfigName`, which is behind the `ExternalVolumes` preview gate on the server. Use `VolumeKindDurableDir` on kind-substrate.
- Template immutability uses `proto.Equal` on the spec. If the server defaults fields KubeClaw leaves unset, an existing same-name template reads as a conflict (fails closed). The live write path has not been run yet.
- The in-process side table is lost on restart. Generation and config SHA are then unknown until the next UpdateActor, and status `ObservedGeneration` reads 0 until then.
- `test/e2e/production` `TestComposedFidelityAlignment` still expects `empty fidelity + golden=false -> NONE, env accepted`. W4-P10 must update it to ADR-016.1. Other composer failures come from the `internal/openclaw` model-gateway requirement.

## Orchestrator note (2026-11-27)

`TestC04ZeroSharedSecretsInGoldenTemplatesNT09AndHardenedOpenClawConfig` updated for W2-P06 Revision 2 (ADR-015 / B3): expects `gateway.auth.mode: token` (no `protocol`, no `device-ed25519`) and forbids `allowInsecureAuth`, `kc-gw-`, `kc-cdp-` in rendered openclaw.json. Carry to W4-P05/W4-P10: production openclaw.json no longer carries `brokerAuth`; the production broker needs the ADR-015 capability-URL scheme.

## Revision 3 (review fixes)

| # | Finding | Fix | Test |
|---|---------|-----|------|
| 3 | `UpdateActor` trusted the target template and remembered an unvalidated response | `validateLiveTemplate` re-checks the target (gvisor selector, modelled fidelity, drop ALL with no added capabilities, digest-pinned image, allowlisted non-secret env, modelled volumes) before the RPC. The response goes through `actorFromProto` and must keep the same UID before `remember()`. | `TestW4P02Rev3_UpdateActorRevalidatesTargetTemplate`, `TestW4P02Rev3_UpdateActorValidatesResponseBeforeRemember` |
| 4 | No env-name allowlist in `actorTemplateToProto` | Closed allowlist `OPENCLAW_GATEWAY_MODE`, `OPENCLAW_GATEWAY_BIND`, `OPENCLAW_CONFIG_PATH`, plus the existing secret-name and secret-value checks. | `TestW4P02Rev3_TemplateEnvAllowlist` |
| 5 | ADR-016.4: config path on the snapshotted state mount; stale `OPENCLAW_GATEWAY_PROTOCOL` | ateapi v1.0.1 has no tmpfs volume kind, so `DeliveryDir=/dev/shm/kubeclaw` (runtime default tmpfs) with `DeliveryOpenClawConfigPath` and `DeliveryAuthIDPath` constants. `OPENCLAW_CONFIG_PATH` points there; `OPENCLAW_GATEWAY_PROTOCOL` removed. The delivery agent contract is documented on `DeliveryDir` in `constants.go`. | `TestW4P02Rev3_ConfigPathIsInMemoryDelivery` |
| 6c | Bearer token accepted spaces | Rejects CR, LF, tab and space, same as storage. | `TestW4P02Rev3_BearerTokenRejectsWhitespace` |

Delivery agent contract (ADR-016.4): the OpenClaw image creates `/dev/shm/kubeclaw` mode 0700; before Gateway start and after every resume or restore it fetches `openclaw.json` and the auth ID from the KubeClaw delivery endpoint via `atenet-egress`, authenticated by the Actor SPIFFE identity (system_info), and writes them mode 0600 by atomic rename; it never copies them to a durable path and refuses to start the Gateway on fetch failure.

Residual risk: with `SNAPSHOT_FIDELITY_MEMORY`, tmpfs pages are part of the memory image. The refetch on restore keeps content fresh but does not keep it out of the snapshot. Closing that needs a tmpfs volume kind upstream or a pre-suspend wipe hook.

Verification: `go build`, `go vet`, `go test -race -count=1` on `./internal/backend/kubernetes/substrate/...` pass; `go test ./internal/conformance/...` and `go build ./...` pass.
