---
id: "W4-P06"
wave: 4
title: "Production network policy backend"
status: "review"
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
  - `go test -race -count=1 ./internal/backend/kubernetes/network/...`: **PASS** (`ok github.com/iMerica/kubeclaw/internal/backend/kubernetes/network 1.657s` — covers `ateapi/v1` compilation & wildcard credential exact-host scoping `NT-08`, zero generic allow-all HTTPS rules, `NT-12`/`C-01` forbidden bare `*`/raw IP/IPv6/IPv4-mapped IPv6/CIDR/`**.domain`/explicit `deny`/L7 HTTP constraints/WebSocket on MITM/`udp`/`tcp`/duplicate host:port rejections, `C-02` direct model-provider bypass rejections including primary/fallback/`expose:gateway`/custom `baseURL` and strict-mode escape-hatch prohibition, `C-06(a)`/`NT-02` WorkerPool egress lockdown & per-tenant isolation assertions, `C-06(b)`/`NT-04` `atenet-egress` SSRF/DNS-rebinding CIDR + IPv4-mapped IPv6 + K8s apiserver IP exclusion validation via `net/netip`, `C-06(c)` non-Substrate default-deny assertions, `V4_ONLY` DNS lookup family check, live-probe fail-closed `CNIEnforced` verification, `C-09` 10s policy cache TTL convergence/revocation pruning/drift detection/post-restart idempotent delete, `ClientSetNetworkPolicyApplier` CRUD via `k8s.io/client-go/kubernetes/fake`, and `conformance.RunPortableSuite` NetworkPolicy compliance).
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
