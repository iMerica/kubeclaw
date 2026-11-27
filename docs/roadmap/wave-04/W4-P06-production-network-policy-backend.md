---
id: "W4-P06"
wave: 4
title: "Production network policy backend"
status: "complete"
priority: "critical"
dependencies:
  - "W4-P02"
  - "W0-P10"
  - "W1-P04"
agent:
  tier: "reasoning"
  role: "network-backend-agent"
parallel_group: "prod-policy"
ownership:
  read:
    - "internal/backend/kubernetes/network/**"
  write:
    - "internal/backend/kubernetes/network/**"
acceptance:
  - "Network conformance tests pass."
  - "Forbidden raw-IP/domain tests fail as expected."
  - "No generic allow-all HTTPS rule is generated."
verification:
  - "go test ./internal/backend/kubernetes/network/..."
deliverables:
  - "internal/backend/kubernetes/network/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P06 Production network policy backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production network policy backend.

## Tasks

1. Compile KubeClaw policy to approved Substrate/CNI/gateway enforcement.
2. Implement capability reporting and fail-closed apply.
3. Prevent model gateway bypass where policy requires mediation.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Network conformance tests pass.
- [x] Forbidden raw-IP/domain tests fail as expected.
- [x] No generic allow-all HTTPS rule is generated.

## Verification

```bash
go test ./internal/backend/kubernetes/network/...
```

## Handoff

- **Changed files**:
  - `internal/backend/kubernetes/network/constants.go`
  - `internal/backend/kubernetes/network/types.go`
  - `internal/backend/kubernetes/network/client.go`
  - `internal/backend/kubernetes/network/compiler.go`
  - `internal/backend/kubernetes/network/cni.go`
  - `internal/backend/kubernetes/network/backend.go`
  - `internal/backend/kubernetes/network/network_test.go`
  - `docs/roadmap/wave-04/W4-P06-production-network-policy-backend.md`
- **Exact upstream versions/commits used**:
  - Agent Substrate: `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`), APIs `ateapi/v1` `EgressPolicy` (`http`, `https`, `tlsPassthrough`, `ports`, `replaceHeaders` via `k8s-credential-provider` `ate-secret://k8s.io/default/<ns>/<secret>/<key>`), `atenet-egress` `DefaultPolicyCacheTTL=10s`, `egress_dns_cache` `dns_lookup_family: V4_ONLY` (or `ALL` only when dual-stack IPv6 verified).
  - Kubernetes `networking.k8s.io/v1` `NetworkPolicy` (reconciled via `k8s.io/api v0.35.3` / `k8s.io/client-go v0.35.3`), aligned with `internal/backend/kubernetes/bootstrap` (`W4-P01`), `internal/backend/kubernetes/substrate` (`W4-P02`), and `internal/backend/kubernetes/model` (`W4-P08`).
- **Commands run and results**:
  - `go test -race -count=1 ./internal/backend/kubernetes/network/...`: **PASS** (`ok github.com/iMerica/kubeclaw/internal/backend/kubernetes/network 1.657s`, covers `ateapi/v1` compilation & wildcard credential exact-host scoping `NT-08`, zero generic allow-all HTTPS rules, `NT-12`/`C-01` forbidden bare `*`/raw IP/IPv6/IPv4-mapped IPv6/CIDR/`**.domain`/explicit `deny`/L7 HTTP constraints/WebSocket on MITM/`udp`/`tcp`/duplicate host:port rejections, `C-02` direct model-provider bypass rejections including primary/fallback/`expose:gateway`/custom `baseURL` and strict-mode escape-hatch prohibition, `C-06(a)`/`NT-02` WorkerPool egress lockdown & per-tenant isolation assertions, `C-06(b)`/`NT-04` `atenet-egress` SSRF/DNS-rebinding CIDR + IPv4-mapped IPv6 + K8s apiserver IP exclusion validation via `net/netip`, `C-06(c)` non-Substrate default-deny assertions, `V4_ONLY` DNS lookup family check, live-probe fail-closed `CNIEnforced` verification, `C-09` 10s policy cache TTL convergence/revocation pruning/drift detection/post-restart idempotent delete, `ClientSetNetworkPolicyApplier` CRUD via `k8s.io/client-go/kubernetes/fake`, and `conformance.RunPortableSuite` NetworkPolicy compliance).
  - `go vet ./internal/backend/kubernetes/network/...`: **PASS** (exit `0`).
  - `git diff --check`: **PASS** (exit `0`).
- **Decisions made**:
  - Implemented `backend.NetworkPolicyBackend` targeting `ateapi/v1` `EgressPolicy` behind a pluggable `EgressPolicyClient` (with an admission-validating in-memory `FakeEgressPolicyClient` modeling the 10s `atenet-egress` cache TTL) paired with a pluggable `NetworkPolicyApplier` (`MemoryNetworkPolicyApplier` and `ClientSetNetworkPolicyApplier`).
  - Enforced fail-closed capability negotiation (`backend.ErrCapabilityUnsupported` wrapping `intent.ErrCapability`): allow-only exact RFC 1123 hosts + single-label `*.domain` + explicit ports (`https`/`http`/`tls`), rejecting bare `*`, `**.domain`, TLD-only wildcards, IP/CIDR literals, explicit `deny`, L7 method/path constraints, WebSocket on MITM, and non-header/TLS/unallowed-host credential injection. When a mediated credential names an exact host covered only by a wildcard allow rule (`*.domain`), the compiler materializes a narrower exact rule carrying `replaceHeaders` so sibling subdomains never receive injected secrets (`NT-08`).
  - Enforced `C-02` rejecting `network.allow` covering any active primary, fallback, custom `baseURL`, or `expose: gateway` provider host unless `unsafeAllowDirectEgress` is explicitly enabled under non-`strict` isolation (always forbidden under `strict`).
  - Emitted and statically validated all three mandatory `C-06` CNI `NetworkPolicy` manifests (`WorkerPool` per-tenant egress lockdown to DNS + minimal `ate-system` endpoints only, `atenet-egress` egress lockdown denying all IPv4/IPv6 private/CGNAT/link-local/loopback/IPv4-mapped-IPv6 CIDRs and K8s apiserver IPs via exact `net/netip` prefix subtraction, and non-Substrate default-deny), omitting public `0.0.0.0/0` IPBlock rules entirely when `network.allow` is empty and defaulting to `dns_lookup_family: V4_ONLY` on IPv4-only clusters.
  - Derived `CNIEnforced` strictly from live `bootstrap.CNIEnforcerProbe` / `bootstrap.ClusterProbe` negative probe results (never assumed from API presence or nil probe) and gated `PolicyStatus.Converged` on the 10s `atenet-egress` policy cache TTL elapsed/verified on both `ApplyPolicy` and `VerifyEnforcement`.
- **Unresolved risks**:
  - Live cluster gRPC transport implementation of `EgressPolicyClient` against `ate-api-server` (`substrate.ateapi.v1.Control`) and live packet-level `NT-02`/`NT-04` execution on `kind-substrate` / GKE Dataplane V2 remain to be wired in `W4-P10`.
- **Follow-up phase IDs**:
  - `W4-P07`, `W4-P10`, `W5-P06`

## Revision 2

Addresses every finding in `rev-w4-p06` (docs/roadmap/evidence/W3-W4-open-review-findings.md). The cross-package `atenet-egress` label note is deferred to W4-P10 per orchestrator; `DefaultAtenetEgressPodLabelKey` stays `app` (matches `deploy/dependencies/substrate/atenet-egress.yaml`).

### Checklist

- [x] Finding 1: EndPort/Protocol validated everywhere; DNS exact 53 UDP/TCP; public ports exact TCP; drift checks EndPort/Protocol.
- [x] Finding 2: `except` strict subsets; full `::ffff:0:0/96`; blank `APIServerCIDRs` fail closed.
- [x] Finding 3: match-all selectors rejected; configured ate-system endpoints and Model Gateway selector/port enforced; full spec drift detection.
- [x] Finding 4: empty mediated `Hosts`, conflicting protocol on same host:port, and unbound effects fail closed.
- [x] Finding 5: `dns_lookup_family` exactly `V4_ONLY` unless dual-stack configured and live-verified.
- [x] Finding 6: label values truncated/hashed to 63; all name hash helpers canonicalize namespace (`""` to `default`, trimmed).
- [x] Minor: scratch comment removed; wildcard `ModelGatewayServiceHost` rejected.

### Finding -> fix -> test

| # | Fix | Test |
|---|-----|------|
| 1 | `validateExplicitPorts` (cni.go) rejects any `endPort`, nil protocol, non-TCP/UDP, named ports. WorkerPool/atenet-egress validators check every peer's ports against an exact `(port, protocol)` allow set (DNS: 53/UDP, 53/TCP). ipBlock rules TCP only; rules mixing ipBlock and selector peers rejected. `verifyAtenetEgressPublicPortsMatch` requires exact TCP, no endPort. | `TestRev2_F1_PortRangeAndProtocolBypass` (workerpool_*, atenet_*, public_ports_drift_*) |
| 2 | `ValidateIPBlockNoPrivateOverlap` requires each `except` to be a strict subset of `cidr` (`isStrictSubPrefix`). Forbidden prefixes derived from `PrivateIPv4CIDRs`/`PrivateIPv6CIDRs` (full `::ffff:0:0/96`). `parseAPIServerCIDRs` errors on blank entries; `New` validates via `validateCNIConfig`. | `TestRev2_F2_IPBlockExceptAndAPIServerCIDRs` |
| 3 | `isSelectorConstraining` treats nil/`{}`/DoesNotExist-only/NotIn-only/blank as match-all. Peers must be `exactNamespaceTarget` + `podSelectorEquals` against configured DNS, `WorkerSubstrateEndpoints` (configured port/protocol only), or Model Gateway (configured port, TCP). Policy podSelectors: atenet-egress exact labels; WorkerPool requires managed-by/isolation/tenant/workload/sandbox labels, no expressions. `ApplyPolicy` records the applied bundle; `VerifyEnforcement` compares live specs with `apiequality.Semantic.DeepEqual` (`verifyBundleMatches`). `validateCNIConfig` rejects empty endpoint labels, bad ports/protocols, blank labels. | `TestRev2_F3_SelectorsEndpointsAndGateway`, `TestRev2_F3_VerifyEnforcementDetectsSelectorDrift` |
| 4 | `buildCredentialEffects` errors on mediated credentials with empty `Hosts` and on wildcard materialization colliding with an existing host:port of a different protocol. `CompileEgressPolicy` asserts every `ruleEffects` key is bound to an emitted rule (defense in depth; unreachable after the other two checks, so no direct negative test). | `TestRev2_F4_MediatedCredentialNeverSilentlyDropped` |
| 5 | `verifyDNSLookupFamily` requires exactly `V4_ONLY` unless `DualStackIPv6Verified` is configured AND live-probed; with dual-stack only `V4_ONLY`/`ALL` accepted. | `TestRev2_F5_DNSLookupFamilyExactV4Only` |
| 6 | `buildNetworkLabels` uses `labelValueFor` (sanitize + hash, <=63). `canonicalRefParts`/`refScopedName` used by `EgressPolicyNameForRef`, `WorkerPoolNetworkPolicyName`, `AtenetEgressNetworkPolicyName`, `NonSubstrateDefaultDenyPolicyName`, `AtespaceNameForRef`; tracked state keyed by `canonicalRefKey`. | `TestRev2_F6_LabelLengthAndCanonicalNames` |
| minor | Scratch comment in `types.go` replaced. Wildcard `ModelGatewayServiceHost` rejected in compiler and `validateCNIConfig`. | `TestRev2_Minor_WildcardModelGatewayServiceHostRejected` |

Validator signatures changed to `ValidateWorkerPoolNetworkPolicy(np, cfg Config)` and `ValidateAtenetEgressNetworkPolicy(np, cfg Config)` (no callers outside this package).

### Commands (Revision 2)

- `go build ./internal/backend/kubernetes/network/...`: PASS
- `go vet ./internal/backend/kubernetes/network/...`: PASS
- `go test -race -count=1 ./internal/backend/kubernetes/network/...`: PASS
- `go test ./internal/backend/kubernetes/network/...`: PASS
- `gofmt -l internal/backend/kubernetes/network`: clean; `git diff --check`: clean

### Residual risks

- `verifyDNSLookupFamily` only runs when `ClusterProbe` is configured; with `CNIProbe` alone the live `dns_lookup_family` is not observed (pre-existing design; W4-P10 should wire `ClusterProbe` in production).
- `New` defaults `EgressClient` to the in-memory fake when nil; production wiring must supply the live client (W4-P10).
- NAT64 prefixes (`64:ff9b::/96`, `64:ff9b:1::/48`) are not in `PrivateIPv6CIDRs`; only relevant on dual-stack clusters with NAT64.
- Cross-package `atenet-egress` selector label mismatch with `model/` deferred to W4-P10.

## November 26 resumption

Revision 3 requires explicit enforcement clients and DNS verification. Network tests cover special-use and cluster CIDR exclusions, conflicting protocols and partial credential bindings. Package build, vet and race tests passed. The cross-package atenet-egress selector still needs end-to-end verification at W4-P10.

## Revision 3

Closes the reviewer's non-blocking items after the PASS review, plus the W4-P07 cross-backend parity addendum. This revision supersedes the Revision 2 residual risks about the in-memory client default, the missing ClusterProbe, and NAT64.

### Checklist

- [x] 1. `New` fails closed when `EgressClient` or `CNIApplier` is nil, unless the test-only `Config.AllowInMemoryClients` is set.
- [x] 2. A nil `ClusterProbe` makes `ApplyPolicy` and `VerifyEnforcement` fail closed. The test-only opt-out is `Config.UnsafeSkipDNSLookupFamilyProbe`.
- [x] 3. Added deny prefixes `224.0.0.0/4`, `240.0.0.0/4`, `192.0.0.0/24`, `198.18.0.0/15`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, plus an optional `Config.ClusterCIDRs`.
- [x] 4. Partial credential binding fails closed.
- [x] 5. Rule-conflict checks now match `credential/compiler.go` `validateEgressRuleConflicts`.
- [x] Addendum (a): a wildcard credential is copied onto covered exact http/https rules. A header bound to two different credentials on one rule returns `ErrConflict`.
- [x] Addendum (b): an exact rule with a different protocol (e.g. tls) that shadows a mediated wildcard credential is rejected.

### Item -> fix -> test

| # | Fix | Test |
|---|-----|------|
| 1 | `backend.go` `New` returns `ErrCapabilityUnsupported` when either client is nil and `AllowInMemoryClients` is false (`types.go`). | `TestRev3_1_NewRequiresLiveClients` |
| 2 | `verifyDNSLookupFamily` errors when `ClusterProbe` is nil unless `UnsafeSkipDNSLookupFamilyProbe` is set. The test helper `newTestBackend` now supplies a verified `ClusterProbe` (V4_ONLY). | `TestRev3_2_DNSLookupFamilyProbeRequired` |
| 3 | `PrivateIPv4CIDRs`/`PrivateIPv6CIDRs` extended (`constants.go`). `Config.ClusterCIDRs` is parsed by `parseClusterCIDRs`, which rejects blank or invalid entries. Those CIDRs are added to the emitted excepts and to the forbidden set in `ValidateIPBlockNoPrivateOverlap(block, apiServerCIDRs, clusterCIDRs, path)`. `buildUniqueSortedCIDRs` drops entries already covered by another entry and keeps the canonical spelling. | `TestRev3_3_ExtraDenyPrefixesAndClusterCIDRs` |
| 4 | `buildCredentialEffects` classifies every rule that reaches the credential host, with exact rules shadowing wildcard rules on the same port. It rejects a host that is also reachable over tls on any port, and a host whose exact rules leave wildcard-only ports uninjected (e.g. `*.github.com:443` plus `api.github.com:8443`). | `TestRev3_4_PartialCredentialBindingRejected` |
| 5 | `validateEgressRuleConflicts` runs inside `ValidateEgressPolicy` and rejects: same host with different protocols on overlapping ports; same host and protocol with different effects; a mediated wildcard shadowed by an exact rule with a different protocol or missing its effects. It applies whether or not credentials are involved. The same header bound twice on one rule returns `ErrConflict`. | `TestRev3_5_EgressRuleConflictParity` |
| Add. | A pass after credential processing copies wildcard effects onto every covered exact http/https rule on the same port, including materialized exact rules. A covered exact rule with a different protocol returns `ErrPolicyViolation`. `addEffect` removes identical duplicate bindings and returns `ErrConflict` when one header has two different bindings. | `TestRev3_Addendum_WildcardCredentialParity` |

### Commands (Revision 3)

- `go build ./internal/backend/kubernetes/network/...`: PASS
- `go vet ./internal/backend/kubernetes/network/...`: PASS
- `go test -race -count=1 ./internal/backend/kubernetes/network/...`: PASS
- `go test ./internal/backend/kubernetes/network/...`: PASS
- `gofmt -l`: clean; `git diff --check`: clean

### Residual risks

- Production wiring (live `EgressPolicyClient`, `NetworkPolicyApplier`, and `ClusterProbe`) must be supplied by W4-P10. Until then, `New` refuses to construct a production backend.
- `ClusterCIDRs` must be populated by W4-P10 from cluster discovery for any pod/service range outside the built-in private ranges.
- Cross-package `atenet-egress` selector label mismatch is still deferred to W4-P10.

## Revision 4

| # | Fix | Test |
|---|-----|------|
| 1 | New exported `ValidateRefIdentity` (compiler.go) requires the trimmed namespace (empty means `default`) to be an RFC 1123 DNS label and the trimmed name to be an RFC 1123 subdomain. It is called from `CompileEgressPolicy` (and so from `ApplyPolicy`), `DeletePolicy` and `VerifyEnforcement`. `canonicalRefKey` now joins with `\x00`. The exported name helpers return strings and cannot report errors; their hashes already join with `\x00`, and every entry point that creates or tracks state validates the ref first. | `TestRev4_1_RefIdentityCollisionRejected` (payload `{tenant-a, "b/c"}` vs `{tenant-a/b, "c"}`) |
| 2 | `AllowInMemoryClients` renamed to `UnsafeAllowInMemoryClients`. `New` accepts only two cases: both clients live, or both nil with the opt-in set. A single nil client is always an error. | `TestRev4_2_InMemoryOptInRequiresBothNil`, `TestRev3_1_NewRequiresLiveClients` |
| 3 | `ruleViews` lowercases `rh.Header` in the effects key, matching the credential backend's `replaceHeaderKey`. | `TestRev4_3_HeaderCaseInsensitiveEffectsKey` |
| 4 | `parseDenyCIDRs` (used for `APIServerCIDRs` and `ClusterCIDRs` by `New`/`validateCNIConfig`) rejects default-route-equivalent prefixes: `/0`, `::ffff:0:0/96` or any shorter mapped prefix, and any IPv6 prefix of length 96 or less that contains all of IPv4-mapped space (e.g. `::/80`). | `TestRev4_4_DefaultRouteEquivalentCIDRsRejected` |
| 5 | Deny lists gain `2001::/32`, `::/96`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `192.88.99.0/24`. Emitted excepts drop entries now covered by `::/96` (`::/128`, `::1/128`). Existing tests that used documentation ranges as "public" were moved to `8.8.8.0/24` / `44.0.0.0/16`. | `TestRev4_5_AdditionalDenyPrefixes`, `TestNT04_AtenetEgressSSRFAndDNSRebindingLockdown` |

### Commands (Revision 4)

- `go build ./internal/backend/kubernetes/network/...`: PASS
- `go vet ./internal/backend/kubernetes/network/...`: PASS
- `go test -race -count=1 ./internal/backend/kubernetes/network/...`: PASS
- `go test ./internal/backend/kubernetes/network/...`: PASS
- `gofmt -l`: clean; `git diff --check`: clean

## Orchestrator acceptance (2026-11-26)

Independent focused re-review of Revision 4 (`01e2f66`): **PASS**. Orchestrator fix: three negative tests used `198.51.100.0/24` (now denied) as a "public" CIDR, which made them fail on the deny list instead of the rule under test; switched to `8.8.8.0/24`. Status set to `complete`.

Carried to W4-P10 (non-blocking):
- Wire live `EgressClient`, `CNIApplier` and `ClusterProbe`; fill `ClusterCIDRs` and real `APIServerCIDRs` from cluster discovery.
- Single writer for the per-workload `EgressPolicy` (shared with W4-P07).
- `atenet-egress` pod label mismatch with `model/constants.go`.
- Credential URIs default the secret namespace to `default`, which the credential backend forbids; pin in integration.
- Typed-nil clients pass the "both live" check in `New` (panic on use, not fail-open).
