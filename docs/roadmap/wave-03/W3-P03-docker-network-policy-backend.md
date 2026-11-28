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

## Revision 1 (W3-P07 prerequisite)

Reopened for the W3-P05 acceptance carry-item: OpenClaw needs egress to the host-side browser broker.

| Item | Fix | Test |
|---|---|---|
| Exact broker allow | `Config.BrowserBrokerEndpointFunc func(WorkloadRef) (string, error)` (wire to `(*tools.Manager).BrowserBrokerSandboxEndpoint`). When `tools.browser` is on, `ApplyPolicy` adds exactly one `allow host.docker.internal:<port>` rule, without `--method/--path` (so WebSocket upgrades are not forced through L7) in both inspection modes. Counted in `AllowedRuleCount`; pruned when browser turns off. | `TestW3P07BrokerAllowRuleExactHostPort`, `TestW3P07BrokerRuleOnlyWhenBrowserEnabled` |
| Fail closed | `ParseBrowserBrokerEndpoint` accepts only `http://host.docker.internal:<1..65535>` (no 9222, leading zero, sign, path, slash, query, userinfo, whitespace, wildcard, range, list, other host or case). Source error or invalid value fails `ApplyPolicy` before any sbx mutation. Nil source: no rule (broker stays denied) plus a warning, so existing callers and the conformance harness keep working. | `TestW3P07BrokerEndpointFailsClosed` (23 payloads + source error) |
| No other host ports | User allow rules for `host.docker.internal`, `gateway.docker.internal`, `*.docker.internal` (any case) are rejected with `ErrPolicyViolation`. Default deny unchanged. | `TestW3P07UserRulesCannotReachHostPorts` |

Verification: `go build`, `go vet`, `go test -race -count=1 ./internal/backend/docker/network/...` PASS; `go test ./internal/conformance/...` PASS.

Residual: the sbx proxy substitutes the broker token per host, not per port (W3-P05 carry). Live check in W3-P07 that a network-only `host.docker.internal:<port>` rule passes the broker WebSocket upgrade.

## Revision 2 (orchestrator, reviewer-prescribed)

Review of Revision 1: REVISE. `isHostAliasDomain` only blocked `*.docker.internal`; `localhost:9222` compiled as an allow. Fix: also reject `localhost`, `*.localhost`, `localhost.localdomain`, `ip6-localhost`, `ip6-loopback`, any `*.internal` (incl. `host.containers.internal`), trailing-dot forms, and loopback rebinding helpers (`*.nip.io`, `*.sslip.io`, `*.xip.io`, `localtest.me`, `lvh.me`). Tests: 12 new subtests in `TestW3P07UserRulesCannotReachHostPorts`. `go test -race ./internal/backend/docker/network/... ./internal/conformance/...`: ok.

Carried to W3-P07 (live): verify whether the sbx v0.54 proxy refuses destinations resolving to loopback or the host gateway (only defence against arbitrary rebinding names). Non-blocking: `EnableCIDRs` (off by default) does not block the Docker Desktop host-gateway range `192.168.65.0/24` or RFC 1918; table-text prune fallback skips any line containing the reserved env.

## Revision 3 (orchestrator, reviewer-prescribed)

Re-review: REVISE on inet_aton numeric hosts (`0x7f000001`, `127.0.0.0x1`, `0x7f.0x1`, `0x7f.0.0.0x1`, `0300.0250.0.0x1`) that libc resolves to 127.0.0.1. Fix: `isInetAtonNumericHost` rejects any hex label (`^0x[0-9a-f]*$`) or all labels numeric-like (`^(0x[0-9a-f]*|[0-9]+)$`). Tests: 6 new subtests in `TestW3P07UserRulesCannotReachHostPorts`. `go test -race ./internal/backend/docker/network/... ./internal/conformance/...`: ok.

## Orchestrator acceptance, W3-P07 prerequisite (2026-11-27)

Independent review of the W3-P07 prerequisite revision(s): **PASS** (after orchestrator-applied W3-P03 Revisions 2-3). Status set to `complete`.

Carried to W3-P07 (live): verify the sbx v0.54 proxy refuses destinations resolving to loopback or the host gateway (DNS rebinding); verify OpenClaw honours `browser.brokerAuth`; verify a network-only broker rule lets the WebSocket upgrade through the sbx proxy; composer sets network `BrowserBrokerEndpointFunc` and applies policy after tools reconcile. Non-blocking: `EnableCIDRs` allows host-gateway/RFC 1918; credential table-text prune fallback skips a whole line that mentions the reserved env.

## Revision 4 (W3-P07 blocker)

Reopened for W3-P07 live blockers B2 and B10 (`docs/roadmap/evidence/W3-P07-local-e2e.md`).

| Finding | Fix | Test |
|---|---|---|
| B2: per-sandbox `sbx policy ls --json` failed to parse (v0.54 `resources` array, `sandbox_id`, `resource_type`); `default-fs-*-allow-all` tripped the allow-all name check | `parser.go`: `resources` decodes a string or `[]string` (any other JSON type fails the listing); `sandbox_id` and `resource_type` mapped; filesystem types (`filesystem:*`) exempt from the permissive check, every other or unknown type treated as network; `allow-all` name heuristic limited to network rules; `default-deny-all` counts only as an active network deny on a catch-all. Sandbox rules with an unknown `resource_type`, unknown decision or no resources now error (fail closed). Multi-resource rules yield one observed rule per resource, so a sandbox catch-all is seen and pruned. | `TestW3P07B2GlobalV054Fixture`, `TestW3P07B2SandboxV054Fixture` (fixtures `test/e2e/local/testdata/policy_ls_*_v054.json`), `TestW3P07B2MultiResourceSandboxRule`, `TestW3P07B2UnknownShapesFailClosed` (7 sandbox and 8 global negative subtests) |
| B10: broker rule `host.docker.internal:<port>` never matches; the sbx proxy evaluates `localhost:<port>` | `compileBrokerRule` emits exactly `localhost:<broker port>` (`BrowserBrokerRuleHost`). The endpoint itself must still be `http://host.docker.internal:<port>`. | `TestW3P07B10BrokerRuleIsLocalhost`; updated `TestW3P07BrokerAllowRuleExactHostPort` |

User rules versus the internal rule: the `localhost:<port>` rule is generated only by `compileBrokerRule` from the validated per-workload broker endpoint (single host and port, never 9222, no method/path). User allow and deny rules still pass the full denylist, so `localhost`, loopback, numeric loopback forms and every host alias (`*.internal`, `*.localhost`, rebinding suffixes) stay rejected, including `localhost:<broker port>` itself. Revision 2 and 3 tests (`TestW3P07UserRulesCannotReachHostPorts`) are unchanged and pass.

Verification: `go build`, `go vet`, `go test -race -count=1 ./internal/backend/docker/network/...` ok; `go test ./internal/conformance/...` ok.

Carry: F-DNS (sbx proxy connects names that resolve to loopback) is unchanged; the validator denylist remains the only defence. Live re-run of the W3-P07 gate without `PolicyShim` is required.

## Revision 5 (ADR-015 / F-DNS)

Reopened for ADR-015 part 3 (DNS-rebinding posture) and the F-DNS row of `docs/roadmap/evidence/W3-P07-local-e2e.md`. Status: review.

| Item | Fix | Test |
|---|---|---|
| F-DNS: allowed names resolving to host-internal addresses | New `rebinding.go`. `ApplyPolicy` (after default-deny verification, before any sbx mutation) resolves every `spec.network.allow` host on the host through `Config.Resolver` (`HostResolver`, default `net.DefaultResolver`, each lookup bounded by `DefaultResolveTimeout` = 5s or an earlier ctx deadline). Refused (`ErrPolicyViolation`) if any A/AAAA answer is in 0/8, 127/8, 169.254/16, 10/8, 172.16/12, 192.168/16, 192.168.65.0/24, 100.64/10, 198.18/15, 224/4, 255.255.255.255, ::/96, fe80::/10, fc00::/7, ff00::/8, or an IPv4-mapped form of these. Resolution error or empty answer fails closed. | `TestADR015_DNSRebindingRefused` (17 subtests: 127.0.0.1.nip.io, localtest.me, attacker name to 127.0.0.1, 10.0.0.5, ::ffff:127.0.0.1, 192.168.65.254, mixed public+172.16.4.4, CGNAT, ULA, metadata, 0.0.0.0, multicast, 198.19.0.1, ::127.0.0.1, resolver error, empty answer, wildcard apex) |
| Wildcards | `*.example.com` resolves the apex `example.com` only. Subdomains are not checked (sbx matches them at connect time); stated in `DNSRebindingLimitation`. | `wildcard_apex_private` subtest asserts only the apex is queried |
| Broker exemption | The `localhost:<port>` broker rule comes from `compileBrokerRule`, never from `spec.network.allow`, so it is never in the resolve list. No name-based exemption exists. | `TestADR015_PublicControlAndBrokerExempt` (resolver sees only `api.github.com`) |
| Capability output | `DNSRebindingLimitation` constant ("DNS rebinding after policy apply is not enforced by the local runtime ..."), new `(*Backend).Limitations()`, appended to `ParityBoundary().Notes` (both modes) and to `PolicyStatus.Warnings` on apply (so `VerifyEnforcement`/doctor see it via tracked warnings). `backend.NetworkCapabilities` has no limitation field and is outside ownership. | `TestADR015_PublicControlAndBrokerExempt` |
| Dry-run | Chosen: dry-run never resolves. It adds a warning listing the names apply would resolve, plus the limitation. | `TestADR015_DryRunDoesNotResolve` |
| Carry-item: EnableCIDRs | `ValidateCIDR` also refuses RFC1918 and 192.168.65.0/24 (and IPv4-mapped forms). | `TestADR015_EnableCIDRsBlocksPrivateAndHostGateway` |

Package tests use a `TestMain` fake resolver (public 203.0.113.10) so no test touches real DNS. The static denylist still rejects nip.io/localtest.me before resolution (defence in depth).

Verification: `go build`, `go vet`, `go test -race -count=1 ./internal/backend/docker/network/...` ok; `go test -count=1 ./internal/conformance/...` ok.

Residual risk: rebinding after apply (TTL change) and wildcard subdomains remain unenforced locally (ADR-015); NAT64 (64:ff9b::/96) answers are not unmapped. Doctor wiring of `Limitations()` and COMPATIBILITY.md text belong to other owners.

## Revision 6 (orchestrator, reviewer-prescribed)

Combined W3 review: REVISE on NAT64. `rebindingBlockedPrefixes` now also blocks `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16` (6to4), `2001::/32` (Teredo), `192.0.0.0/24`, `240.0.0.0/4` (whole prefixes, fail closed). Tests: 7 new subtests in `TestADR015_DNSRebindingRefused`. `go test -race ./internal/backend/docker/network/...`: ok.

## Orchestrator acceptance, W3-P07 blocker + ADR-015 revisions (2026-11-27)

Combined independent W3 review: **PASS** (after orchestrator-applied W3-P03 Revision 6 NAT64 blocks). Orchestrator also made the W3-P01 post-start and post-409 re-inspect fail closed (`runtime/backend.go`; tests pass). Status set to `complete`.

Carried to W3-P07 rerun (non-blocking): browser-sandbox inspect decode should require `secrets`/`host_mounts` keys present; preflight wildcard check misses `0.0.0.0/0` and `::/0`; `forbiddenBrowserAllow` misses bracketed IPv4-mapped and numeric loopback forms; `ValidateCDPURL` should require the `/s/kc-ph-<64hex>/` path when the browser is enabled; capability at rest in openclaw.json; Docker Hub pull window; Chromium trust of the sbx proxy CA for HTTPS.
