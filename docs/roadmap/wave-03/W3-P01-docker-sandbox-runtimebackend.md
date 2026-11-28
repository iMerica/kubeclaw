---
id: "W3-P01"
wave: 3
title: "Docker Sandbox RuntimeBackend"
status: "complete"
priority: "critical"
dependencies:
  - "W2-P08"
agent:
  tier: "economical"
  role: "docker-backend-agent"
parallel_group: "local-runtime"
ownership:
  read:
    - "internal/backend/docker/runtime/**"
  write:
    - "internal/backend/docker/runtime/**"
acceptance:
  - "RuntimeBackend conformance lifecycle tests pass."
  - "Delete semantics are explicit."
verification:
  - "go test ./internal/backend/docker/runtime/..."
deliverables:
  - "internal/backend/docker/runtime/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P01 Docker Sandbox RuntimeBackend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Docker Sandbox RuntimeBackend.

## Tasks

1. Implement create/start/stop/status/delete lifecycle through supported Docker Sandbox interfaces.
2. Map KubeClaw local target to a sandbox without leaking sbx concepts upstream.
3. Handle missing Docker login/runtime cleanly.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] RuntimeBackend conformance lifecycle tests pass.
- [x] Delete semantics are explicit.

## Verification

```bash
go test ./internal/backend/docker/runtime/...
```

## Handoff

- **Changed files**:
  - `internal/backend/docker/runtime/constants.go`
  - `internal/backend/docker/runtime/runner.go`
  - `internal/backend/docker/runtime/preflight.go`
  - `internal/backend/docker/runtime/backend.go`
  - `internal/backend/docker/runtime/runtime_test.go`
  - `docs/roadmap/wave-03/W3-P01-docker-sandbox-runtimebackend.md`
- **Exact upstream versions / digests used** (per `docs/roadmap/COMPATIBILITY.md` and `ADR-005`):
  - Docker Sandboxes CLI (`sbx`): `>= v0.54.0` (tested against `sbx v0.54.0` `4bec4a5ce093466e54b034146965b143d065dc09`)
  - OpenClaw image: `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`
  - Docker Sandboxes base `shell` kit (Schema `v3`): `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4`
- **Commands run and results**:
  - `go test -race -count=1 ./internal/backend/docker/runtime/...`: **PASS** (all unit, security-negative, fail-closed preflight, v3 kit manifest, and `conformance.RunPortableSuite` tests pass with `-race`).
- **Decisions made**:
  - Enforced `C-01` at the `ExecCommandRunner` boundary by invoking `exec.CommandContext(ctx, spec.Bin, spec.Args...)` exclusively and explicitly rejecting shell binaries (`sh`, `bash`, `zsh`, etc.), plus strict regex validation on workload identifiers (`SandboxNameForRef`, `ValidateSandboxName`), mount paths (`ValidateHostDir`), and `@sha256:` digest-pinned image/kit references (`ValidateDigestPinnedRef`).
  - Enforced `ADR-005` create/delete/mount invariants: always `--no-input` on `sbx create`, never `--clone`, always `--force` on `sbx rm`, loopback-only `127.0.0.1:18789` port binding, and explicit `<WS_DIR>` + `<STATE_DIR>:/home/node/.openclaw` mounts (no rootfs overlay for OpenClaw state).
  - Implemented fail-closed `Preflight(ctx)` checking `sbx` binary + semver `>= v0.54.0`, host virtualization (`kern.hv_support=1` on darwin, `/dev/kvm` on linux), `sandboxd` daemon & Docker login (`sbx diagnose --json`), and Locked Down `default-deny-all` baseline policy (`sbx policy ls --json`). `Capabilities(ctx)` and `RuntimeCapabilities()` dynamically reflect actual preflight verification rather than hardcoding `VerifiedSandboxRuntime=true`.
  - Defaulted `SupportsIdleSuspend` to `false` (matching `PortableBaselineCapabilities` and `ADR-005` since `shell` kit PID 1 does not supervise OpenClaw Gateway across `sbx stop`), returning `backend.ErrCapabilityUnsupported` / `intent.ErrCapability` from `Suspend`/`Resume` when false while also supporting `SupportsIdleSuspend=true` (for supervising `v3` kits) and explicit `Stop`/`Start` helpers.
  - Added Schema `v3` `KitManifest` modeling, validation, and YAML rendering (`DefaultOpenClawKitManifest`, `RenderKitManifestYAML`) for custom supervising `v3` kits (`W3-P05`).
- **Unresolved risks**:
  - Live end-to-end `sbx` daemon execution tests could not run inside the restricted sandbox environment (`docker login service unavailable (-50)` / `sandboxd.sock: operation not permitted`); live `sbx` tests remain gated on `W3-P07` on a host with `sandboxd`, Docker login, and hardware virtualization.
  - `SupportsIdleSuspend` remains `false` by default until the supervising `v3` kit is packed and verified in `W3-P05`.
- **Follow-up phase IDs**:
  - `W3-P02`, `W3-P03`, `W3-P04`, `W3-P05`, `W3-P06`, `W3-P07`

## Revision 2 (W3-P07 blocker)

Reopened for W3-P07 live-gate blockers (docs/roadmap/evidence/W3-P07-local-e2e.md).

| Finding | Fix | Test |
|---------|-----|------|
| B1 live `sbx policy ls --json` misparsed | `policyEntry.Resources` decodes string or array (`stringList`); reads `resource_type` and `status`. Filesystem rules (`default-fs-*-allow-all`) are ignored for network classification. Permissive detection still applies to network and untyped rules, including unknown statuses. Baseline requires an active `default-deny-all` network (or untyped) deny covering `**`. Unknown `resources` shape fails decode and falls to the fail-closed text path. Live fixtures copied to `internal/backend/docker/runtime/testdata/`. | `TestB1PolicyLiveShapeV054` (2 live fixtures pass, 10 negative subtests), `TestB1PreflightPassesWithLiveFixture` |
| B7 Ensure after Stop: 409 on port publish | Ensure rejects any gateway publish on an explicit non-loopback host IP, starts the stopped sandbox, re-inspects, and skips publish when the 127.0.0.1 binding is present. A publish 409 is success only when its body names exactly one binding `127.0.0.1:<hostPort>/tcp4` to the gateway port; a follow-up inspect must show no non-loopback binding. Publish spec stays `127.0.0.1:...`. | `TestB7EnsureAfterStopIdempotent`, `TestB7EnsureAfterStopFailsClosed` (0.0.0.0 409, other host port, other sandbox port, two bindings, non-409 error, existing wildcard publish) |
| B9 `InnerHostVerification: true` | `RuntimeCapabilities()` sets `Network.InnerHostVerification = false`, matching the forward-bypass network backend. | `TestB9InnerHostVerificationFalse`; conformance suite passes |

Verification: `go build`, `go vet`, `go test -race -count=1` on `./internal/backend/docker/runtime/...` and `./internal/conformance/...`: ok.

## Revision 3 (ADR-015 / B4)

No runtime code change was needed. B4 is fixed in W3-P05 tools: the browser runs in a second sandbox created by the tools Manager from `DefaultSBXShellKit` (its template ships dockerd, verified live on sbx v0.54.0) with no workspace, mounts, ports or secrets. The OpenClaw sandbox needs no dockerd and no `/opt/kubeclaw` mount, and `Ensure` is unchanged. See W3-P05 "Revision 7 (ADR-015 / B4)". Verification: `go build`, `go vet`, `go test -race -count=1 ./internal/backend/docker/runtime/... ./internal/conformance/...`: ok. Status: review.

## Orchestrator acceptance, W3-P07 blocker + ADR-015 revisions (2026-11-27)

Combined independent W3 review: **PASS** (after orchestrator-applied W3-P03 Revision 6 NAT64 blocks). Orchestrator also made the W3-P01 post-start and post-409 re-inspect fail closed (`runtime/backend.go`; tests pass). Status set to `complete`.

Carried to W3-P07 rerun (non-blocking): browser-sandbox inspect decode should require `secrets`/`host_mounts` keys present; preflight wildcard check misses `0.0.0.0/0` and `::/0`; `forbiddenBrowserAllow` misses bracketed IPv4-mapped and numeric loopback forms; `ValidateCDPURL` should require the `/s/kc-ph-<64hex>/` path when the browser is enabled; capability at rest in openclaw.json; Docker Hub pull window; Chromium trust of the sbx proxy CA for HTTPS.
