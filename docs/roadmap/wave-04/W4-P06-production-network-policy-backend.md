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

## Revision 5 (W4-P10 prerequisite)

Reopened by owner follow-up. Status set to `review`.

| # | Carry-item | Fix | Test |
|---|------------|-----|------|
| 1 | Single writer for the per-workload `EgressPolicy` | New `contribution.go`. The network backend is the only writer. The credential backend publishes a typed `CredentialContribution` into a shared `ContributionRegistry` (`Config.CredentialContributions`). Field ownership: network owns every rule (protocol, host, port, and which header/prefix slots carry a credential); credential owns only each slot's `CredentialURI`. `mergeCredentialContribution` fails closed when the contribution is absent, at a different generation (transient), has an extra slot (would widen egress), misses a slot (would drop a credential), has duplicates, or names a `default`-namespace URI. The registry is generation-monotonic and remembers withdrawals, so out-of-order publishes cannot regress it. Digest is recomputed after merge. Without a registry, mediated credentials fail closed unless the test-only `UnsafeSkipCredentialContributions` (or `UnsafeAllowInMemoryClients`) is set. | `credential/singlewriter_test.go`: `TestSingleWriter_*` (out-of-order, stale generation, withdrawal, widen/drop payloads `evil.example.com`, `api.github.com:8443`, dropped/empty/renamed/duplicate slot, concurrent 20-generation reconcile under `-race`); `TestRev5_MissingRegistryFailsClosed` |
| 2 | Live `EgressClient`, `CNIApplier`, `ClusterProbe`; real `ClusterCIDRs`/`APIServerCIDRs` | `live.go`: `NewLiveConfig` wires `ClientSetNetworkPolicyApplier`, `bootstrap.KubeClusterProbe` and a new active `PodCNIProbe` (control pod must reach the kubernetes Service, then a pod under a default-deny egress NetworkPolicy must not; inconclusive fails closed; objects cleaned up). `discovery.go`: `DiscoverClusterNetwork` reads `default/kubernetes` Service ClusterIPs + EndpointSlice addresses (API server), node `podCIDRs`, `ServiceCIDR` objects and `kube-system/kubeadm-config`. Fails closed if any category is empty or the kubernetes ClusterIP lies outside every service CIDR. Discovered values are unioned with explicit config. `NewLiveConfig` rejects nil/typed-nil clients, a missing registry and any `Unsafe*` option. `New` rejects typed-nil `EgressClient`, `CNIApplier`, `CNIProbe`, `ClusterProbe`. | `TestRev5_DiscoveryKindLike`, `TestRev5_DiscoveryFailsClosed`, `TestRev5_NewLiveConfig`, `TestRev5_NewRejectsTypedNilClients`, `TestRev5_LiveKindDiscovery` (env-gated) |
| 3 | Credential URIs defaulting the secret namespace to `default` | `buildCredentialEffects` rejects mediated credentials when the workload namespace is empty or `default` (`ErrPolicyViolation`); URIs are pinned to the workload namespace. | `TestRev5_DefaultNamespaceCredentialURIRejected` |
| 4 | `atenet-egress` label mismatch | Not changed here; belongs to W4-P08 (another agent). | n/a |

Live kind (`kind-substrate`, read-only) discovery result: APIServerCIDRs `10.96.0.1/32, 172.18.0.2/32`; ClusterCIDRs `10.244.0.0/16, 10.244.0.0/24, 10.96.0.0/16`; all five sources present.

### Commands (Revision 5)

- `go build` / `go vet ./internal/backend/kubernetes/network/... ./internal/backend/kubernetes/credential/...`: PASS
- `go test -race -count=1` on both trees: PASS
- `KUBECLAW_LIVE_KIND=1 go test -run LiveKind ./internal/backend/kubernetes/network/`: PASS
- `gofmt -l`: clean

### Residual risks (Revision 5)

- No live ateapi/v1 `EgressPolicyClient` exists: `EgressPolicy` lives in ate-api-server (gRPC + PostgreSQL), not a Kubernetes object, and `google.golang.org/grpc` plus ateapi stubs are not in `go.mod`. `NewLiveConfig` requires the caller to supply one and fails closed otherwise. Needs a dependency decision (owner).
- `PodCNIProbe` was not run against kind (it creates pods; this task forbade mutation). Needs a digest-pinned image with `nc` and a probe namespace without pre-existing default-deny.
- `ContributionRegistry` is in-process; both backends must run in the same controller process.
- Test-only flags `UnsafeSkipCredentialContributions` (network) and `UnsafeDirectEgressPolicyWrites` (credential) keep legacy tests working; `NewLiveConfig` rejects them.

## Revision 6 (W4-P10 prerequisite)

Reopened by owner follow-up. Status: `review`.

### A. Live ateapi EgressPolicy client

`ateapi_client.go`: `GRPCEgressPolicyClient` implements `EgressPolicyClient` over gRPC (`substrate.ateapi.v1.Control`: `Get/Create/Update/DeleteActorEgressPolicy`, `ListActors`). Upstream models one EgressPolicy named `default` per Actor; resource `version` is the revision and `update_time + 10s` is the convergence deadline. Put is get, then create on NotFound, no-op when rules are equal, else update with `uid`/`version` preconditions. The response must echo the requested rules or the call fails.

- TLS is mandatory: explicit `RootCAs` (the `servicedns.podcert.ate.dev/identity` ClusterTrustBundle), `ServerName` (`api.ate-system.svc`), TLS 1.2+. There is no plaintext, system-roots or `InsecureSkipVerify` path.
- Auth matches the server's `authentication.yaml` (`jwtProviders`, issuer `kubernetes`, audience `api.ate-system.svc`). The client sends a per-RPC bearer ServiceAccount token, and that token requires transport security. An empty or malformed token is never sent.
- Fail closed. Missing config returns `ErrBackendUnavailable` from the constructor. Every gRPC error maps by code only: NotFound becomes `ErrNotFound`; InvalidArgument becomes `ErrPolicyViolation`; Aborted, AlreadyExists and FailedPrecondition become `ErrConflict`; Unauthenticated, PermissionDenied and Unimplemented become `ErrBackendUnavailable`; anything else becomes `ErrTransient`. Server status messages and the token are never placed in errors.
- Reads reject anything KubeClaw does not model: all-ports, actor-JWT header effects, rules with zero or several protocols, unknown rule fields, foreign atespace, a name other than `default`, version 0 and pending delete.
- `ResolveActor` (required) maps `(atespace, EgressPolicyNameForRef)` to the Actor name. W4-P10 wires it to the substrate backend's actor naming.
- `NewLiveConfig` now passes `Base.ClusterCIDRs` as explicit discovery input.

Dependency rule (AGENTS.md):

| Item | Answer |
|------|--------|
| Capability | Typed gRPC client for the ate-api-server `Control` service. EgressPolicy lives in ate-api-server (gRPC + PostgreSQL), not in the Kubernetes API. |
| Why not owned | The wire contract is Agent Substrate's public API. Hand-writing protobuf encoding would duplicate it and drift. gRPC is the only transport the server exposes. |
| Pinned version | Stubs copied verbatim from `go.ate.dev/substrate v1.0.1` `api/ateapi/v1`, which matches the live image `ghcr.io/agent-substrate/substrate/ateapi:v1.0.1@sha256:5d9f6da2...`. SHA-256: `ateapi.pb.go` `3763c179...59dd`, `ateapi_grpc.pb.go` `6ec82ad4...c9545`, `ateapi.proto` `ee882967...3f9e`, `LICENSE` `cfc7749b...d30`. Modules added: `google.golang.org/grpc v1.78.0`, which brings `google.golang.org/protobuf v1.36.10` (was 1.36.8), `google.golang.org/genproto/googleapis/rpc v0.0.0-20251029180050-ab9386a59fda` and `golang.org/x/oauth2` 0.30.0 to 0.32.0. |
| Why copied, not required | Requiring `go.ate.dev/substrate v1.0.1` raises the repo `go` directive to 1.27.0. Through MVS it also moves `k8s.io/*` from 0.35.3 to 0.37.0 and `golang.org/x/net` from 0.47 to 0.60. That is too much churn for one client package. grpc v1.78.0 is the newest release that does not bump `x/net`/`x/sys`. |
| Maintenance + license review | Apache-2.0 for both substrate and grpc-go, compatible with this repo; the LICENSE is kept next to the stubs. To refresh: copy the three files from the module at the cluster's image tag, record the new digests, then re-run `TestRev6_Ateapi*` and the live test. |
| Adapter boundary | The stubs live in `network/internal/ateapiv1`, so only `internal/backend/kubernetes/network` can import them. Everything above that uses the existing `EgressPolicyClient` interface and the KubeClaw `EgressPolicy` types; no proto type leaks out. |
| Exit strategy | Remove `ateapi_client.go` and `internal/ateapiv1`, then drop grpc from go.mod. Callers depend only on `EgressPolicyClient`, which has an in-memory fake. Once the repo is on Go 1.27 and k8s 0.37, switch to requiring the upstream module. |

### B. Reviewer findings on Revision 5

| # | Finding | Fix | Test |
|---|---------|-----|------|
| 1 (blocking) | `discovery.go` accepts partial data | New `DiscoverClusterNetworkWithOptions` (`ExplicitClusterCIDRs`). It uses every `spec.ClusterIPs` and every Service and EndpointSlice port (new `APIServerPorts`), and paginates node, EndpointSlice and ServiceCIDR lists. Each IP family present in the ClusterIPs needs at least one pod CIDR and one service CIDR of that family. Discovery fails if any node lacks podCIDRs and no explicit ClusterCIDRs are set. Every node podCIDR must sit inside an authoritative supernet (kubeadm `podSubnet` or explicit), and a missing supernet fails closed. A Forbidden or NotFound from ServiceCIDRs or kubeadm-config is named in the error, and kept as the cause, whenever that source was needed. | `TestRev6_1_DiscoveryRejectsPartialData` (reviewer payload plus one subtest per rule), `TestRev6_1_DiscoveryForbiddenSourcesNotSilent`, `TestRev6_1_DiscoveryPaginatesNodes` |
| 2 (blocking) | `PodCNIProbe` verdicts | The image must match `<repo>@sha256:<64 hex>`. `classifyProbePod`: only reason `Completed` with exit 0 counts as reached, and only reason `Error` with exit 1 counts as blocked. Every other outcome is inconclusive and returns an error (OOMKilled, exit 127/2/143, eviction, image pull failure, missing status). Pods use `imagePullPolicy: IfNotPresent` with 100m CPU, 32Mi memory and 16Mi ephemeral-storage as both requests and limits. Cleanup errors other than NotFound are returned and clear `ActiveProbeExecuted`. | `TestRev6_2_ProbeImageMustBeDigestPinned`, `TestRev6_2_ClassifyProbePod`, `TestRev6_2_ProbeVerdicts` |
| NB | Merge pins URI namespace | `mergeCredentialContribution` rejects a `default` workload namespace (EqualFold) and any contributed URI whose namespace differs from the workload namespace. `validateContributedHeader` rejects `default` with EqualFold. | `TestRev6_MergePinsURINamespace` (`tenant-b`, `kube-system`, upper-case ref ns, `DEFAULT` at publish) |
| NB | Publish generation bounds | `Publish` rejects `Generation <= 0`. Generations are only compared, never incremented, so `MaxInt64` is accepted and terminal. | `TestRev6_PublishGenerationBounds` |
| NB | Unbind revokes the live EgressPolicy | New `Backend.RevokeCredentials`, registered by `network.New` through `ContributionRegistry.SetRevoker`. It takes the same per-ref lock as `ApplyPolicy`, removes every rule that carries `replaceHeaders`, and falls back to deleting the policy (deny all) when the narrowed write fails. If both writes fail it returns the error. It also drops tracked state, so `VerifyEnforcement` stops reporting enforced. Credential `UnbindCredentials` blocks on `WithdrawAndRevoke` and fails closed when no network backend is registered. | credential `TestRev6_UnbindRevokesLiveEgressPolicy`, `TestRev6_UnbindFailsClosedWithoutRevocation` |
| NB | Unsafe options with live clients | Any non-fake `EgressClient`/`CNIApplier` marks the backend live. `New` then rejects `UnsafeAllowInMemoryClients`, `UnsafeSkipCredentialContributions` and `UnsafeSkipDNSLookupFamilyProbe`, and `mergeContribution` never skips. `TestClientSetNetworkPolicyApplier_CRUD` now uses a real registry. | `TestRev6_UnsafeOptionsRejectedWithLiveClients` |

ateapi client tests (bufconn with real TLS and bearer auth): `TestRev6_AteapiClientRoundTrip`, `...ListPaginates`, `...ConstructionFailsClosed`, `...TransportAndAuthFailClosed` (untrusted CA, server-name mismatch, wrong/empty token, token-source error, resolver error; no write happens and no token appears in errors), `...UnmodelledReadsFailClosed`, `...ErrorsOmitServerMessages`, `...RejectsInvalidPolicyBeforeRPC`.

### Commands (Revision 6)

- `go build`, `go vet` on `./internal/backend/kubernetes/network/... ./internal/backend/kubernetes/credential/...`: PASS
- `go test -race -count=1` on both trees: PASS
- `go test ./internal/conformance/...`: PASS
- `go build ./...`: PASS; `go mod verify`: all modules verified; `go mod tidy` changed only go.sum
- Live, read-only (`kind-substrate`, port-forward `deploy/ate-api-server 18443:443`, `servicedns` trust bundle, `ate-client` token with audience `api.ate-system.svc`): `KUBECLAW_LIVE_KIND=1 ... go test -run 'TestRev6_LiveKindAteapiReadOnly|TestRev5_LiveKindDiscovery'`: PASS. TLS and auth succeeded, with 0 atespaces and 0 EgressPolicies. A bogus token gets `Unauthenticated`, which maps to `ErrBackendUnavailable`. Discovery found `APIServerPorts [443 6443]` with all five sources. No objects were created or modified; the TokenRequest was the only write.

### Residual risks (Revision 6)

- Revocation reaches `atenet-egress` only after its 10s policy cache TTL.
- `ResolveActor` must match the substrate backend's actor naming (`substrate/compiler.go` `actorNameForRef`), and the network and substrate atespace naming must agree. Both are W4-P10 wiring.
- `ContributionRegistry` and the revoker are in-process; a single revoker per registry (last `network.New` wins).
- `PodCNIProbe` has still not run against kind, because it creates pods. It needs a digest-pinned image with `nc` (busybox `nc -z` exits 1 on connect failure).
- `UpdateActorEgressPolicy` relies on server-side `uid`/`version` preconditions. A concurrent writer outside KubeClaw surfaces as `ErrConflict`.

## Revision 7 (W4-P10 prerequisite)

Reviewer REVISE on Revision 6. Status: `review`.

| # | Finding | Fix | Test |
|---|---------|-----|------|
| 1 (blocking) | Unknown fields checked only on `EgressRule` | `rejectUnknownFields` walks every set field with protoreflect (messages, lists, maps) and rejects any non-empty `GetUnknown()` at any depth. It runs in `fromProto` (every Get, Create, Update, Put no-op read, List read) and on each `ListActorsResponse`. A stored policy with hidden fields is no longer treated as equal, so Put rewrites it. Delete responses are not decoded. | `TestRev7_1_UnknownFieldsRejectedAtAnyDepth` (EgressPolicy, ResourceMetadata, EgressRule, HttpsRule, HttpRule, TlsPassthroughRule, HttpRuleEffects, CredentialHeader, Ports, UpdateTime, ListActorsResponse Actor, hidden credential effect is not a no-op put) |
| 2 | `RevokeCredentials` returns on a read error | Any non-NotFound read error (violation, unknown fields, unmodelled effects, transient, unavailable) drops tracked state and deletes the policy (deny all). If the delete fails, both errors are returned. | `TestRev7_2_RevokeDeletesOnReadError` |
| 3 | `SetRevoker` last-wins | `SetRevoker` returns an error; a registry accepts one revoker. `New` fails when the registry already has one. | `TestRev7_3_SetRevokerOnce` |
| 4 | Convergence skew; revision 0 skipped | `IsPolicyConverged` (gRPC) rejects `revision <= 0` with `ErrPolicyViolation` and requires `now >= update_time + TTL + AteapiClockSkewMargin` (5s). | `TestRev7_4_ConvergenceRevisionAndSkew`, `TestRev6_AteapiClientRoundTrip` (margin step) |
| 5 | TlsPassthrough ports on write | `ValidateEgressPolicy` already required ports; `egressPolicyToProto` now also rejects nil or empty `tlsPassthrough.ports`. | `TestRev7_5_TLSPassthroughPortsRequired` |
| 6 | go.mod block | grpc and protobuf moved to the direct require block; `go mod tidy` clean. | `go mod verify` |
| Note | nc exit 1 ambiguity | `ProbeDefaultDenyEgress` requires the `default/kubernetes` ClusterIP to parse as an IP literal, so nc does no DNS and exit 1 cannot mean a resolver failure. The control pod already runs the same command against the same literal and must reach it. | `TestRev7_ProbeTargetMustBeIPLiteral` |

### Commands (Revision 7)

- `go build`, `go vet` on `./internal/backend/kubernetes/network/... ./internal/backend/kubernetes/credential/...`: PASS
- `go test -race -count=1` on both trees: PASS
- `go test ./internal/conformance/...`: PASS
- `go build ./...`: PASS; `go mod tidy`, `go mod verify`: all modules verified

### Residual risks (Revision 7)

- The 5s skew margin assumes NTP-synced nodes; larger skew still under-reports the wait.
- Revocation still reaches `atenet-egress` only after its 10s cache TTL.
- The fake `FakeEgressPolicyClient.IsPolicyConverged` keeps the old `revision > 0` behavior (in-memory, test-only clock).

## Orchestrator acceptance, Revisions 5-7 (2026-11-27)

Independent focused re-review of Revision 7: **PASS**. Status set to `complete`. Dependency: `google.golang.org/grpc v1.78.0` added (user-approved); upstream `go.ate.dev/substrate v1.0.1` ateapi/v1 stubs vendored byte-identical under `network/internal/ateapiv1` (requiring the module would bump go 1.26.1 -> 1.27.0 and k8s.io 0.35.3 -> 0.37.0).

Carried to W4-P10:
- Wire `NewLiveConfig` with the ateapi gRPC client, one shared `ContributionRegistry` for network + credential, `ResolveActor` matching substrate actor naming, and matching atespace naming.
- Run `PodCNIProbe` live (digest-pinned image with `nc`).
- Revocation lags up to the 10s `atenet-egress` cache TTL; 5s clock-skew margin assumes NTP.
- A transient read error during unbind deletes the policy (deny-all, intended).
- Test-only `FakeEgressPolicyClient.IsPolicyConverged` still skips revision 0.
- Earlier W4-P07 items: 40-bit atespace hash, placeholder rotation via `\x00` separator, namespace-policy reload convergence.

## Note (2026-11-27, W4-P02 Revision 2)

The vendored ateapi v1.0.1 stubs moved byte-identical from `network/internal/ateapiv1` to `internal/backend/kubernetes/internal/ateapiv1` so the substrate backend's live `SubstrateClient` can share them. The generated files and `LICENSE` keep the Revision 6 digests. Network changed import paths only, and its tests pass under `-race`.
