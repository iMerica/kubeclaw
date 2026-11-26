---
id: "W3-P03"
wave: 3
title: "Docker network policy backend"
status: "complete"
priority: "critical"
dependencies:
  - "W3-P01"
  - "W1-P04"
agent:
  tier: "economical"
  role: "docker-policy-agent"
parallel_group: "local-policy"
ownership:
  read:
    - "internal/backend/docker/network/**"
  write:
    - "internal/backend/docker/network/**"
acceptance:
  - "Network conformance tests pass for supported semantics."
  - "Unsupported method/path/CIDR cases fail clearly."
verification:
  - "go test ./internal/backend/docker/network/..."
deliverables:
  - "internal/backend/docker/network/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P03 Docker network policy backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Docker network policy backend.

## Tasks

1. Compile KubeClaw network intent to sandbox-scoped Docker policy.
2. Use locked-down/default-deny posture.
3. Expose capability gaps from Wave 0 rather than pretending parity.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Network conformance tests pass for supported semantics.
- [x] Unsupported method/path/CIDR cases fail clearly.

## Verification

```bash
go test ./internal/backend/docker/network/...
```

## Handoff

### Changed files

- `internal/backend/docker/network/types.go`
- `internal/backend/docker/network/validate.go`
- `internal/backend/docker/network/parser.go`
- `internal/backend/docker/network/backend.go`
- `internal/backend/docker/network/network_test.go`
- `docs/roadmap/wave-03/W3-P03-docker-network-policy-backend.md`

### Exact upstream versions / commits used

- Docker Sandboxes CLI (`sbx`): `v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`, per `docs/roadmap/COMPATIBILITY.md` & `W0-P03-docker-policy.md`)
- Built-in `shell` kit reference: `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4`
- OpenClaw workload reference: `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`
- Go toolchain: `go1.27.3 darwin/arm64`

### Commands run and results

- `go vet ./internal/backend/docker/network/...` -> exit `0`
- `go test -race -count=1 ./internal/backend/docker/network/...` -> `PASS` (`ok github.com/iMerica/kubeclaw/internal/backend/docker/network 1.759s`)
  - Covers: explicit `<host>:<port>` emission (`https->443`, `http->80`, `tls->explicit port`), zero `sh -c`/shell invocations (`C-01`), positional `sbx policy ls --no-input --json <sandboxName>` (`sbx v0.54.0`), strict host/sandbox/binary/CIDR/method/path/rule-ID validation (`C-01`), deterministic revocation pruning & allow->deny prune-before-add (`C-09`), idempotent `DeletePolicy` (`C-09`), fail-closed `VerifyEnforcement` on missing/permissive/malformed-JSON/nested/`http`/`https`/port-qualified `default-deny-all` or sandbox rule drift (including omitted-sandbox catch-all allow rules), IPv4/IPv6/IPv4-mapped unspecified+loopback+metadata CIDR blocks (`C-09`), `forward-bypass` vs `l7-mitm` (`--method ANY --path /**`) parity boundary & `RequireStrictInnerHostParity` fail-closed gate (`C-09`/`NT-05`), active gateway model provider direct-egress rejection across all 5 providers + fallbacks + custom empty/invalid `BaseURL` (`C-02`), fail-closed `ErrCapabilityUnsupported`/`intent.ErrCapability` rejections (`NT-12`: `default != deny`, `udp`, `tcp`, `**.domain`, IP/CIDRs, `httpConstraints`, `deny`, `allowWebSocketOnHTTP`, `kubernetes` target), and full `conformance.RunPortableSuite` in both `forward-bypass` and `l7-mitm` modes.

### Security review revisions (`rev-w3-p03`)

1. Fixed `listSandboxRules` (`backend.go`) to invoke `sbx policy ls --no-input --json <sandboxName>` positionally (matching `sbx v0.54.0`; removed invalid `--sandbox` flag on `policy ls`), and updated `fakePolicyRunner` + call assertions to enforce positional `SANDBOX` and reject `--sandbox` on `policy ls`.
2. Hardened `evaluateDefaultDenyOutput`, `inspectGlobalDefaultDeny`, and `isPermissiveCatchAllResource` (`parser.go`) to fail closed on malformed/non-JSON output, include `http`/`https` rule types in `isNetworkRule`, and detect port-qualified and comma-separated catch-alls (`**:*`, `**:443`, `*:443`, `0.0.0.0/0:*`, `[::/0]:*`).
3. Removed the silent blind spot in `collectSandboxRules` (`parser.go`): sandbox-scoped `allow` catch-all rules with omitted `sandbox` field are always observed, flagged as drift in `VerifyEnforcement`, and pruned in `ApplyPolicy`/`DeletePolicy` (fallback catch-all skip restricted strictly to `decision == "deny"`).
4. Expanded `ValidateCIDR` (`validate.go`) to block `0.0.0.0/8`, `::/128`, and IPv4-mapped IPv6 loopback/metadata/unspecified prefixes (`::ffff:0.0.0.0/104`, `::ffff:127.0.0.0/104`, `::ffff:169.254.0.0/112`, plus mapped-prefix unwrapping).
5. Hardened `removeSandboxRule` (`backend.go`) to validate `Method`/`Path` via `ValidateHTTPMethod`/`ValidateHTTPPath`, tightened `ValidateRuleID` (`validate.go`) to strict allowlist regex `^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`, and failed closed in `validateDirectModelEgressC02` when `ModelProviderCustom` (primary or fallback) uses gateway mediation with an empty or unparseable `BaseURL`.

### Decisions made

- **Argv-only execution (`C-01`)**: Reused `internal/backend/docker/runtime.CommandRunner` / `CommandSpec` and added defensive binary/arg checks in `runSBX` rejecting shells, leading `-`, and control characters.
- **Mandatory explicit `<host>:<port>` (`ADR-013`)**: Every `sbx policy allow/deny network` rule emits explicit `<host>:<port>` (`https->443`, `http->80`, explicit port required for `tls`) to prevent `sbx`'s bare-hostname all-TCP-port widening trap.
- **Explicit `forward-bypass` parity boundary (`C-09`, `ADR-013`)**: Modeled `HTTPSInspectionMode` (`HTTPSInspectionForwardBypass` default vs `HTTPSInspectionL7MITM` emitting `--method ANY --path /**` on `http`/`https` while keeping `protocol: tls` opaque). `NetworkCapabilities().InnerHostVerification` accurately reports `false` under `forward-bypass` and `true` under `l7-mitm`; `PolicyStatus.Warnings` surfaces the parity boundary warning, and `Config.RequireStrictInnerHostParity` fails closed with `ErrCapabilityUnsupported` when `forward-bypass` is active.
- **Portable intersection by default (`ADR-013`, `NT-12`)**: Non-portable extensions (`deny`, `httpConstraints`, `cidrs`, `allowWebSocketOnHTTP`) default to disabled and fail closed with `backend.ErrCapabilityUnsupported` (wrapping `intent.ErrCapability`). Opt-in flags (`EnableExplicitDeny`, `EnableHTTPConstraints`, `EnableCIDRs`) remain gated behind explicit backend config and still enforce fail-closed invariants (loopback/metadata/unspecified/IPv4-mapped/catch-all CIDR blocks, dangling `httpConstraints` rejection, same-scope allow+deny conflict rejection, no `httpConstraints` on `tls`).
- **Deterministic prune-before-add (`C-09`)**: `ApplyPolicy` diffs live sandbox-scoped `sbx policy ls --no-input --json <sandboxName>` output (strictly filtering out global/non-editable/other-sandbox rules while never dropping sandbox-scoped `allow` catch-alls), prunes revoked/duplicate/conflicting rules deterministically by `--id` before adding missing desired rules, and treats pre-creation `ErrNotFound` as empty observed state.

### Unresolved risks

- Live `sbx v0.54.0` microVM execution tests (validating real `sbx policy ls --sandbox <name> --json` JSON schema and live `NT-03`/`NT-05` probes against `sandboxd`) are deferred to `W3-P07` (local integration tests) and `W5-P06` (cross-backend security negative suite); unit/conformance tests here use a faithful fake `CommandRunner` grounded in `W0-P03` and `W0-P11` evidence.
- Under `HTTPSInspectionL7MITM`, transparent (`--noproxy '*'`) clients inside `sbx` microVMs fail with `l7 enforcement unavailable` (`W0-P03` §3); callers choosing `l7-mitm` must ensure workload clients honor `HTTP_PROXY`/`HTTPS_PROXY`.

### Follow-up phase IDs

- `W3-P04` (Docker credential backend — coordinates `sbx secret set-custom` MITM behavior with network allow rules)
- `W3-P06` (Local backend assembly / `kubeclaw doctor` — wires `docker/network` into the local `backend.Backend` and surfaces `ParityBoundary()`)
- `W3-P07` (Local Docker integration tests)
- `W5-P06` (Cross-backend security negative suite: `NT-03`, `NT-05`, `NT-12`)
