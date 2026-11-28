---
id: "W3-P06"
wave: 3
title: "Local status and doctor probes"
status: "complete"
priority: "high"
dependencies:
  - "W3-P05"
  - "W1-P08"
agent:
  tier: "economical"
  role: "diagnostics-agent"
parallel_group: "local-integration"
ownership:
  read:
    - "internal/doctor/docker/**"
    - "internal/status/**"
  write:
    - "internal/doctor/docker/**"
acceptance:
  - "Normal diagnosis uses KubeClaw terminology."
  - "Advanced mode can expose underlying sandbox identifiers."
verification:
  - "go test ./internal/doctor/docker/..."
deliverables:
  - "internal/doctor/docker/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P06 Local status and doctor probes

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Local status and doctor probes.

## Tasks

1. Add local runtime, policy, credential and OpenClaw health checks.
2. Report Docker-specific details only in advanced diagnostics.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Normal diagnosis uses KubeClaw terminology.
- [x] Advanced mode can expose underlying sandbox identifiers.

## Verification

```bash
go test ./internal/doctor/docker/...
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

## Handoff (2026-11-27)

Changed files (all new): `internal/doctor/docker/{doctor.go,copy.go,redact.go,render.go,doctor_test.go}`.

Upstream: no new dependencies; sbx v0.54 not required by tests (all fakes).

Design:
- `Doctor` composes injected probe interfaces: `RuntimeProbe` (runtime.Backend Preflight+Status), `PolicyProbe` (network.Backend VerifyEnforcement), `CredentialProbe`, `GatewayProbe` (openclaw.Launcher), `ToolsProbe` (tools.Manager), optional `IdentityProbe`. Compile-time assertions prove the existing backends satisfy runtime/policy/gateway/tools probes.
- Checks: runtime, sandbox, policy, credentials, openclaw, tools, browser (+ identifiers in Advanced only, excluded from rollup so the verdict is identical across modes).
- Normal mode: only copy from `copy.go` (KubeClaw terms); backend messages, errors, endpoints, ports, IDs are dropped (`Details=nil`). Advanced mode: backend messages/warnings, endpoints, preflight details, sandbox identifiers.
- Fail closed: nil probe or error -> Unknown; Healthy only when all positive booleans hold (e.g. policy requires Enforced+DefaultDenyVerified+Converged; browser requires Ready+SandboxVerified+NoSandboxForbidden+endpoint; empty preflight is Unhealthy). Unknown Health values roll up to Unknown. Unsafe env credentials -> Degraded (C-03).
- Redaction in both modes (Diagnose and again in Render): exact injected secrets plus patterns for Authorization headers, bearer tokens, `*token*/secret/password/key=` pairs, `kc-ph-*` placeholders, sk-/ghp_/xox/tskey keys, URL token params.

Tests: `TestNormalModeUsesKubeClawTerminology`, `TestAdvancedModeExposesSandboxIdentifiers`, `TestSecretsRedactedInBothModes`, `TestRedactNegative` (8 payload subtests), `TestFailClosed` (20 subtests x both modes, also asserts no token/sbx leak on error paths), `TestUnsafeEnvCredentialsDegradedNotHealthy`, `TestBrowserDisabledIsHealthy`, `TestMissingIdentityDoesNotChangeVerdict`, `TestRollupUnknownHealthFailsClosed`.

Commands: `go build ./internal/doctor/docker/...` ok; `go vet` ok; `go test -race -count=1 ./internal/doctor/docker/...` ok; `go test ./internal/doctor/docker/...` ok.

W3-P05 carry-items, what doctor observes: tools status exposes broker endpoint, sandbox endpoint, token env and placeholder (Advanced, placeholder redacted); doctor cannot observe the real bound broker port vs preferred `BrokerPort` in dry-run, broker token rotation, `keyLocks` growth, or per-port proxy substitution.

Unresolved risks / carry-items (W3-P07 composer, W3-P0x backend owners):
- `credential.Backend` has no read-only status method; composer must implement `CredentialProbe` (e.g. cache last `BindCredentials` result). Gap.
- No backend exposes sandbox names/container IDs; `IdentityProbe` must be implemented by the composer or a backend hook added. Gap.
- `runtime.Backend.Preflight` and `network.Backend.VerifyEnforcement` may invoke sbx; doctor runtime cost/timeouts are the caller's ctx.
- Dry-run `ToolsStatus.BrowserBrokerEndpoint` reports preferred `BrokerPort`, so a dry-run browser check may show a stale port in Advanced output.
- Pattern redaction is best-effort for unknown secret formats; composer should pass known secrets via `Doctor.Secrets`.
- No CLI wiring (`kubeclaw doctor --advanced`) in this phase; copy references that flag. Follow-up: W3-P07.

## Revision 2 (2026-11-27)

New file `internal/doctor/docker/revision2_test.go`; `redact.go` rewritten as an ordered rule table; `doctor.go`, `render.go`, `doctor_test.go` updated.

| # | Finding | Fix | Test |
|---|---------|-----|------|
| 1 | Quoted JSON keys leak | key/value rule allows optional closing quote `("?\s*[=:]\s*)` | `TestRevision2RedactPayloads/F1_json_token`, `/F1_json_api_key` |
| 2 | URL userinfo leaks | `scheme://user:pass@` -> `scheme://[REDACTED]@` | `/F2_url_userinfo` |
| 3 | PEM private keys leak | `(?s)BEGIN..PRIVATE KEY..END` rule, applied first | `/F3_pem_private_key`, `/F3_pem_openssh` |
| 4 | Cookie, `bearer:`, X-Amz-Signature/Credential, AKIA, encoded secret forms | Cookie/Set-Cookie/Proxy-Authorization header rule; `bearer`, `signature`, `credential`, `session`, `cookie` added to sensitive key names; generalized sensitive query-param rule; `AKIA/ASIA` key IDs; exact secrets also scrubbed in query/path-escaped and base64 std/rawstd/url/rawurl forms | `/F4_cookie_header`, `/F4_bearer_colon`, `/F4_amz_signature`, `/F4_amz_credential`, `/F4_aws_key_id`; `TestRevision2ExactSecretEncodedForms` (7 subtests) |
| 5 | Detail map keys unredacted | Diagnose and Render redact keys as well as values | `TestRevision2DetailKeysRedacted` |
| 6 | Tools healthy on nil error alone | tools/browser require `Ref` to match the requested workload and `ObservedGeneration > 0`, else Unknown | `TestFailClosed/tools_zero`, `TestFailClosed/tools_wrong_workload` |
| 7 | Render prints Details for any Advanced report | unexported `detailsRedacted` set only by `Diagnose`; Render prints Details only when set | `TestRevision2RenderRequiresDiagnose` |

Commands: `go build`, `go vet`, `go test -race -count=1 ./internal/doctor/docker/...`: all ok.

Remaining risk: pattern redaction is still best-effort for unknown secret formats. Base64 forms of an exact secret are only matched when they are aligned at the start of the encoded value.

## Revision 3 (orchestrator, reviewer-prescribed)

Second review (REVISE) found variant leaks; orchestrator applied the exact prescribed fixes in `redact.go`:
- Key/value rule: quote after key is `(?:\\?["'])?`; added `credentials?`, `private[_-]?key`, `passphrase`; quoted values handle escapes.
- URL userinfo: `([a-z][a-z0-9+.-]*://)[^/\s@]+@` (user-only and empty-user forms).
- PEM: END marker optional (`|\z`) so truncated keys are redacted.

Tests: `TestRevision2RedactPayloads/R3_*` (9 subtests). `go vet` and `go test -race -count=1 ./internal/doctor/docker/...`: ok.

## Orchestrator acceptance (2026-11-27)

Independent focused re-review of Revision 3: **PASS**. Status set to `complete`.

Carried to W3-P07 (non-blocking):
- Composer supplies the credential probe (cache last `BindCredentials`) and the identity probe; passes known secrets (gateway token, broker token) in `Doctor.Secrets`.
- Wire `kubeclaw doctor --advanced` (CLI owner).
- Dry-run tools status reports preferred `BrokerPort`.
- Base64 of an exact secret is caught only at its first byte; colliding redacted detail keys overwrite each other (`doctor.go:108`); bare `pass` key not redacted.
