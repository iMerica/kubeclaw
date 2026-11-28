---
id: "W3-P04"
wave: 3
title: "Docker credential backend"
status: "complete"
priority: "critical"
dependencies:
  - "W3-P01"
  - "W1-P05"
agent:
  tier: "economical"
  role: "docker-credential-agent"
parallel_group: "local-policy"
ownership:
  read:
    - "internal/backend/docker/credential/**"
  write:
    - "internal/backend/docker/credential/**"
acceptance:
  - "Credential conformance tests pass."
  - "Secret scanning of generated sandbox artifacts finds no durable key."
verification:
  - "go test ./internal/backend/docker/credential/..."
deliverables:
  - "internal/backend/docker/credential/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P04 Docker credential backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Docker credential backend.

## Tasks

1. Map mediated credentials to Docker host-side credential proxy where supported.
2. Ensure real secret values are not written into sandbox config or logs.
3. Implement explicit fallback behavior only if approved.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Credential conformance tests pass.
- [x] Secret scanning of generated sandbox artifacts finds no durable key.

## Verification

```bash
go test ./internal/backend/docker/credential/...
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

### Handoff Record (2026-11-26)

- **Changed files**:
  - `internal/backend/docker/credential/resolver.go`: Pluggable local `SecretResolver` contract (`SecretQuery`, `SecretResolver`, `SecretResolverFunc`) with `MemoryResolver`, `EnvResolver`, `FileResolver` (`os.OpenRoot`-confined, rejecting parent directory symlinks, file symlinks, and traversal), `KeychainResolver` (macOS `security find-generic-password` via argv slice, defaulting empty `OS` to `runtime.GOOS`, validating `ServicePrefix`, zeroing stdout/stderr buffers), `ChainResolver`, and `NewDefaultResolver` — all failing closed without leaking secret values into error messages.
  - `internal/backend/docker/credential/validate.go`: Fail-closed validation enforcing `C-01` (strict workload/sandbox/secret/placeholder identifiers, valid `Isolation.Level`, POSIX env vars, RFC 7230 HTTP header names, printable-ASCII header prefixes, strict hostnames rejecting bare `*`, `**`, IP/CIDR, TLD wildcards), `ADR-009` / `ADR-013` (`inject.location != "header"` and unallowed or `protocol: tls`-only credential hosts rejected with `backend.ErrCapabilityUnsupported` / `intent.ErrCapability`), and `C-03` (`expose: env` rejected unless `UnsafeAllowEnv == true` and `Isolation.Level != strict`).
  - `internal/backend/docker/credential/backend.go`: Implemented `backend.CredentialBackend` (`ValidateSources`, `BindCredentials`, `UnbindCredentials`) for Docker Sandboxes (`sbx v0.54.0`) using `SecretRunner` (`exec.CommandContext` argv slices via `dockerruntime.ExecCommandRunner`) and `sbx secret set-custom --no-input --sandbox <name> --host <host> --env <VAR> --placeholder kc-ph-{rand} --value-stdin` with secret material delivered strictly via `Stdin`, `redactSecretBytes` + `wipeResolvedSecrets`, `enforceSafeSecretArgs` (including `-t<value>`), exact-token table parsing, `ErrNotFound`-tolerant `listSandboxPlaceholders` in `BindCredentials`, fail-closed placeholder verification on `set-custom`, `Placeholders(ref)` inspection, stale secret pruning, and deterministic idempotent `UnbindCredentials` (`ErrNotFound` treated as success).
  - `internal/backend/docker/credential/credential_test.go`: Unit tests, canary secret-hygiene scanner (`assertNoCanaryLeaks` across argv/env/errors/status/rendered kit & env artifacts), `C-01`/`C-03`/`NT-08` negative tests, resolver & review-regression tests, deterministic cleanup/pruning tests, and `conformance.RunPortableSuite` integration (`Credentials`, `OwnershipAndCleanupIntegration`, `StatusRollup`, etc.).
  - `docs/roadmap/wave-03/W3-P04-docker-credential-backend.md`: Updated status to `review`, checked off acceptance criteria, and recorded handoff.
- **Exact upstream versions/commits used**:
  - Docker Sandboxes CLI (`sbx`): `v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`), `sbx secret set-custom` (Experimental, `--value-stdin`, `--placeholder 'kc-ph-{rand}'`, `--sandbox`), `sbx secret ls --sandbox <name> --json`, `sbx secret rm -f --sandbox <name> --placeholder <ph>`.
- **Commands run and results**:
  - `go test -v -race -count=1 ./internal/backend/docker/credential/...`: **PASS** (all unit, resolver, secret-hygiene canary, `C-01`/`C-03`/`NT-08` negative, cleanup, and `conformance.RunPortableSuite` tests pass with `-race`).
  - `go vet ./internal/backend/docker/credential/...`: **PASS** (exit 0).
- **Decisions made**:
  - Defined `SecretRunner` in `internal/backend/docker/credential` using `dockerruntime.CommandSpec`/`CommandResult` aliases so `dockerruntime.ExecCommandRunner` (which enforces `exec.CommandContext` argv-only execution and rejects shell binaries) satisfies `SecretRunner` directly, while adding `enforceSafeSecretArgs` to forbid `--value`, `--token`, `-t`, and `--show-error` flags.
  - Bound `expose: mediated` credentials via `sbx secret set-custom --value-stdin` and kept `expose: gateway` credentials out of sandbox injection (validated in `ValidateSources` and counted in `GatewayBoundCount`), matching `ADR-009` and `conformance.RunPortableSuite`.
  - Delivered `expose: env` (when explicitly opted in via `UnsafeAllowEnv` under non-`strict` isolation) with `Mediated: false, UnsafeEnvActive: true` and explicit warnings without placing durable secret values in `sbx secret`, status structs, or generated artifacts (`C-03`).
- **Unresolved risks**:
  - Live `sbx secret set-custom` execution against `sandboxd` could not run inside the restricted terminal environment (`open /Users/michael/.docker/config.json: operation not permitted`, `(-50)`); live end-to-end verification against `sandboxd` remains gated on `W3-P07`.
  - `sbx secret set-custom` is marked Experimental in `sbx v0.54.0`; JSON field names from `sbx secret ls --json` across future `sbx` releases should be monitored (current parser supports JSON arrays, wrapped objects, NDJSON, and table fallback).
- **Follow-up phase IDs**:
  - `W3-P05`, `W3-P06`, `W3-P07`

## Revision 2 (W3-P07 prerequisite)

Reopened for the W3-P05 acceptance carry-item: `BindCredentials` pruned the tools-owned broker token.

| Item | Fix | Test |
|---|---|---|
| Reserved name | `ReservedBrokerTokenEnv = "KUBECLAW_BROWSER_BROKER_TOKEN"`. Validation rejects any credential whose `name` or `env` equals it in any case (no `set-custom` runs). | `TestW3P07ReservedBrokerTokenEnvRejected` (exact, lower, mixed, one-letter case variant; reserved name) |
| Prune keeps only the broker token | JSON/NDJSON listing skips entries whose env is exactly the reserved name; table fallback skips lines carrying it as an exact token. Lowercase, suffixed, space-padded and env-less entries are still pruned. `UnbindCredentials` also leaves it (the tools manager removes its own on disable/Delete). | `TestW3P07PruneKeepsOnlyExactReservedBrokerToken` |
| Doctor credential probe (W3-P06 carry-item) | `(*Backend).CredentialStatus(ctx, ref)` returns the last successful non-dry-run bind (copy, no commands, no secrets); `ErrNotFound` before bind, after dry-run only, and after unbind. Satisfies `doctor/docker.CredentialProbe`. | `TestW3P07CredentialStatusAccessor` |

Verification: `go build`, `go vet`, `go test -race -count=1 ./internal/backend/docker/credential/...` PASS; `go test ./internal/conformance/...` PASS.

Residual: preservation trusts the env field reported by `sbx secret ls`; an in-sandbox agent cannot create sandbox-scoped secrets, so this is not agent-controlled.

## Orchestrator acceptance, W3-P07 prerequisite (2026-11-27)

Independent review of the W3-P07 prerequisite revision(s): **PASS** (after orchestrator-applied W3-P03 Revisions 2-3). Status set to `complete`.

Carried to W3-P07 (live): verify the sbx v0.54 proxy refuses destinations resolving to loopback or the host gateway (DNS rebinding); verify OpenClaw honours `browser.brokerAuth`; verify a network-only broker rule lets the WebSocket upgrade through the sbx proxy; composer sets network `BrowserBrokerEndpointFunc` and applies policy after tools reconcile. Non-blocking: `EnableCIDRs` allows host-gateway/RFC 1918; credential table-text prune fallback skips a whole line that mentions the reserved env.

## Revision 3 (W3-P07 blocker)

Reopened for W3-P07 blocker B6 (docs/roadmap/evidence/W3-P07-local-e2e.md).

| Finding | Fix | Test |
|---------|-----|------|
| B6a `custom_secrets` key ignored | Wrapped listing accepts `custom_secrets` (sbx v0.54) and `customSecrets` (older). Fail closed: a JSON object with no known key, a known key with the wrong type, a malformed array/NDJSON, or an invalid placeholder returns an error instead of an empty list. JSON input never falls through to the table parser. Live fixture copied to `internal/backend/docker/credential/testdata/secret_ls_v054.json`. | `TestB6aParsesLiveCustomSecretsFixture`, `TestB6aUnknownShapesFailClosed` (8 subtests) |
| B6b re-bind fails "env already exists" | Bind lists scoped entries (env, placeholder, targets). An existing env with the same host set is updated in place with `--placeholder <existing>`. If the hosts differ, the old placeholder is removed first so no stale target survives. An in-place update that reports a different placeholder fails closed (PolicyViolation). The reserved broker token entry is filtered out of the listing, so it is never reused, overwritten or pruned; reserved-name rejection is unchanged. | `TestB6bRebindReusesPlaceholderAndKeepsBrokerToken`, `TestB6bHostChangeRemovesStaleTargets`, `TestB6bInPlaceUpdateMustNotSwapPlaceholder`, `TestB6bReservedBrokerEntryNeverReused`; existing `TestW3P07*` reserved-token tests pass |

Verification: `go build`, `go vet`, `go test -race -count=1` on `./internal/backend/docker/credential/...` and `./internal/conformance/...`: ok.

## Orchestrator acceptance, W3-P07 blocker + ADR-015 revisions (2026-11-27)

Combined independent W3 review: **PASS** (after orchestrator-applied W3-P03 Revision 6 NAT64 blocks). Orchestrator also made the W3-P01 post-start and post-409 re-inspect fail closed (`runtime/backend.go`; tests pass). Status set to `complete`.

Carried to W3-P07 rerun (non-blocking): browser-sandbox inspect decode should require `secrets`/`host_mounts` keys present; preflight wildcard check misses `0.0.0.0/0` and `::/0`; `forbiddenBrowserAllow` misses bracketed IPv4-mapped and numeric loopback forms; `ValidateCDPURL` should require the `/s/kc-ph-<64hex>/` path when the browser is enabled; capability at rest in openclaw.json; Docker Hub pull window; Chromium trust of the sbx proxy CA for HTTPS.
