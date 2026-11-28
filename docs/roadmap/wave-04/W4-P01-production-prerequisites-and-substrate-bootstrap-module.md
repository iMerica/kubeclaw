---
id: "W4-P01"
wave: 4
title: "Production prerequisites and substrate bootstrap module"
status: "complete"
priority: "critical"
dependencies:
  - "W2-P08"
  - "W0-P12"
agent:
  tier: "economical"
  role: "k8s-platform-agent"
parallel_group: "prod-bootstrap"
ownership:
  read:
    - "internal/backend/kubernetes/bootstrap/**"
    - "deploy/dependencies/**"
  write:
    - "internal/backend/kubernetes/bootstrap/**"
    - "deploy/dependencies/**"
acceptance:
  - "Bootstrap is deterministic and version-pinned."
  - "Missing security prerequisite fails closed."
verification:
  - "go test ./internal/backend/kubernetes/bootstrap/..."
deliverables:
  - "internal/backend/kubernetes/bootstrap/**"
  - "deploy/dependencies/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P01 Production prerequisites and substrate bootstrap module

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production prerequisites and substrate bootstrap module.

## Tasks

1. Encode exact approved dependency versions from COMPATIBILITY.md.
2. Detect/install Agent Substrate and required cluster prerequisites.
3. Do not silently install privileged components without preflight/consent.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Bootstrap is deterministic and version-pinned.
- [x] Missing security prerequisite fails closed.

## Verification

```bash
go test ./internal/backend/kubernetes/bootstrap/...
```

## Handoff

- **Changed files**:
  - `internal/backend/kubernetes/bootstrap/versions.go`
  - `internal/backend/kubernetes/bootstrap/probe.go`
  - `internal/backend/kubernetes/bootstrap/kube_probe.go`
  - `internal/backend/kubernetes/bootstrap/preflight.go`
  - `internal/backend/kubernetes/bootstrap/planner.go`
  - `internal/backend/kubernetes/bootstrap/bootstrap_test.go`
  - `deploy/dependencies/compatibility-manifest.yaml`
  - `deploy/dependencies/README.md`
  - `deploy/dependencies/substrate/namespace.yaml`
  - `deploy/dependencies/substrate/sandboxconfig-gvisor.yaml`
  - `deploy/dependencies/substrate/ate-controller.yaml`
  - `deploy/dependencies/substrate/atenet-egress.yaml`
  - `deploy/dependencies/substrate/k8s-credential-provider.yaml`
  - `deploy/dependencies/substrate/workerpool-gvisor.yaml`
  - `docs/roadmap/wave-04/W4-P01-production-prerequisites-and-substrate-bootstrap-module.md`
- **Exact upstream versions/commits/digests used**:
  - OpenClaw: `2026.6.10` (`ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`)
  - Agent Substrate: `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`): `ateworker-gvisor` (`@sha256:fd0c6a46...`), `atecontroller` (`@sha256:b63519a8...`), `envoy-dataplane` (`@sha256:6f59332e...`), `atenet` (`@sha256:ccfa3265...`), `kubernetes-secrets` (`@sha256:46a2872c...`)
  - gVisor: `release-20261102.0` (`systrap`, `SandboxConfig` `gvisor-default`, `arm64` `gvisor.tar.zstd` `sha256:f702ae92...`, `amd64` `gvisor.tar.zstd` `sha256:a1439ffb...`, standalone `arm64` `gvisor.tar.bz2` `sha256:909c95f2...`)
  - Agentgateway: `v1.7.0` (`cr.agentgateway.dev/agentgateway:v1.7.0@sha256:60216aaf...`, `cr.agentgateway.dev/controller:v1.7.0@sha256:87c1363b...`, charts `agentgateway-standalone`, `agentgateway`, `agentgateway-crds`)
  - Chromium: `159.0.8154.13` (`chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9`)
  - CNI reference: `docker.io/kindest/kindnetd:v20260820-69b56db7`
- **Commands run and results**:
  - `go test -race -count=1 ./internal/backend/kubernetes/bootstrap/...`: PASS (all tests including `NT-01` negative scenarios, `KubeClusterProbe` discovery fakes, `AllowPrivilegedInstall` consent enforcement, deterministic `PlanDigest`, IPv4 `V4_ONLY` vs dual-stack `ALL`, and `deploy/dependencies/**` validation)
- **Decisions made**:
  - Modeled cluster discovery, node sysctl inspection, and live CNI negative probing behind pluggable interfaces (`ClusterProbe`, `NodeSysctlInspector`, `CNIEnforcerProbe`) with a real `client-go` discovery/resource implementation (`KubeClusterProbe`) that fails closed when active node/CNI inspectors are absent rather than inferring enforcement from `networking.k8s.io/v1` API presence.
  - Defaulted `atenet-egress` `egress_dns_cache` to `dns_lookup_family: V4_ONLY`, permitting `ALL` only when `DualStackIPv6Verified: true` is both requested and confirmed by the cluster probe.
  - Gated privileged installation planning (`atelet`, `ateworker-gvisor`) behind explicit `AllowPrivilegedInstall: true`.
  - Omitted unverified `@sha256:` digests for secondary `ate-system` components not yet pinned in `docs/roadmap/COMPATIBILITY.md` (carrying forward `C-10` tracking for `atelet`/`ate-api-server`/`podcertificate-controller`).
- **Unresolved risks**:
  - Live cluster integration against real `kind-substrate` or GKE Dataplane V2 + `certificates.k8s.io/v1beta1` nodes is deferred to `W4-P10` (only `client-go` fakes and unit stubs ran in this phase).
  - Secondary Substrate control-plane image digests (`atelet`, `ate-api-server`, `ate-idp-server`, `atenet-router`, `podcertificate-controller`, `postgres`, `rustfs`) remain to be pinned in `COMPATIBILITY.md` per `C-10`.
- **Follow-up phase IDs**:
  - `W4-P02`, `W4-P06`, `W4-P10`, `W7-P02`

## Revision 2 (W4-P10 blocker)

Reopened for W4-P10 live-gate findings F1, F2, F10, E1, E2 (ADR-016.3). Unit tests only; the live cluster was not modified.

- [x] F1 fixed, fail closed kept for the egress MITM bundle.
- [x] F2, F10 fixed.
- [x] E1, E2 owned by bootstrap: plan, dry run, apply, verify, idempotent.

| Finding | Fix | Tests (`bootstrap/revision_w4p10_test.go`) |
|---|---|---|
| F1 | `RequiredTrustBundles()` is only `egress-mitm.ate.dev:mitm:primary-bundle` (upstream `egressmitmtrust_controller.go`); `TrustBundleEgressMITM` now holds that exact name. `system-roots.ate.dev` is built into atelet and no longer required. Matching is exact (no prefix or signer-only match). | `TestW4P10_F1_SystemRootsNotRequired`; negatives `TestW4P10_F1_EgressMITMBundleStillFailClosed` (none, system-roots only, signer only, bare domain, other bundle of same signer, suffix-extended name) |
| F10 | `CheckCertificateAPIs` uses `certificates.k8s.io/v1` when it serves both PodCertificateRequest and ClusterTrustBundle (listed through the dynamic client, since client-go v0.35 has no typed v1 CTB client), else v1beta1. `CertificateAPIsStatus.APIGroupVersion` records the choice; check messages name it. | `TestW4P10_F10_PrefersV1ClusterTrustBundle` (v1beta1-only object ignored), `TestW4P10_F10_FallsBackToV1beta1` (v1 serves only CSRs; nil dynamic), `TestW4P10_F10_NeitherVersionFailsClosed` |
| F2 | `KubeClusterProbe.CheckCNIEnforcement` fills an empty or `unknown` `CNIName` from kube-system DaemonSets (`kindnet`, `cilium`, `anetd`, `calico-node`, ...). Informational only. | `TestW4P10_F2_DetectsKindnet`; negative `TestW4P10_F2_NameNeverImpliesEnforcement` |
| E1 | New `environment.go` `ReconcileEnvironment`: on IPv4-only clusters (every node InternalIP and pod CIDR IPv4) rewrites every `dns_lookup_family` line in ConfigMap `ate-system/atenet-egress` to `V4_ONLY` (upstream v1.0.1 ships several `ALL` lines in `envoy.yaml`), keeps comments, and rolls the Deployment via pod-template annotation `kubeclaw.ai/egress-dns-lookup-family`. No rewrite with IPv6 addresses, no addresses, or `DualStackIPv6Verified`. Preflight `extractDNSLookupFamily` now reports any non-`V4_ONLY` occurrence, and the check fails on any non-`V4_ONLY` value (not only `ALL`). | `TestW4P10_E1E2_DryRunShowsChangesAndMutatesNothing`, `TestW4P10_E1E2_ApplyIsIdempotentAndPreflightPasses`, `TestW4P10_E1_NoRewriteUnlessIPv4Only`, `TestW4P10_E1_MissingEgressFailsClosed`, `TestW4P10_E1_PreflightRejectsAnyNonV4Occurrence` |
| E2 | Same entry point plans `net.ipv4.conf.all.proxy_arp=1` per failing node (from `NodeSysctlInspector`), applies through `NodeSysctlSetter` only with `AllowPrivilegedInstall`, sets `proxy_ndp` best effort as upstream does, and re-inspects to verify. `KindDockerSysctlSetter` mirrors upstream `hack/create-kind-cluster.sh` (`docker exec <node> sysctl -w ...`, no shell, node name regex, sysctl allowlist, value `1` only). | `TestW4P10_E2_FailClosedPaths` (no consent, no setter, no inspector, write did not take, setter error), `TestW4P10_E2_KindDockerSysctlSetter` (exact argv; refuses `n; rm -rf /`, `-it`, `kernel.core_pattern`, value `0`) |

Existing test updates: the "missing system-roots" NT-01 case was removed (now a valid cluster); the fake KubeClusterProbe fixture uses the real signer and no longer plants a stray `ALL` key.

Verification (2026-11-27): `go build`, `go vet`, `go test -race -count=1 ./internal/backend/kubernetes/bootstrap/...` PASS; `go test ./internal/conformance/...` PASS; dependents `kubernetes/{substrate,browser,network}` PASS.

Handoff / risks:
- W4-P10 must call `ReconcileEnvironment` (dry run first, then with `KindDockerSysctlSetter` and consent on kind-substrate). Non-kind clusters need their own `NodeSysctlSetter` (node config or a privileged DaemonSet); none is shipped.
- `proxy_arp` set at runtime does not survive a node restart (the E2 cause); rerun the reconcile after restarts.
- The E1 rollout restarts atenet-egress once on first run even if the ConfigMap is already `V4_ONLY`, because the annotation is new.

## Revision 3 (review fixes)

Reviewer REVISE on Revision 2 (non-blocking items 2, 3, 4). Unit tests only; no cluster touched.

| Finding | Fix | Test (`bootstrap/review_fixes_test.go`) |
|---|---|---|
| 2 E1 without consent | `ReconcileEnvironment` now plans E1 and E2 first, then requires `AllowPrivilegedInstall` for any change (ConfigMap rewrite, rollout, or sysctl) and a `SysctlSetter` when nodes fail, before the first write. | `TestReview_ConsentRefusalMutatesNothing` (E1 only, E1+E2, missing setter; asserts no write actions on the fake clientset and no setter calls) |
| 3 kind target | `KindDockerSysctlSetter.ClusterName` is required; before `docker exec` it runs `docker inspect` and requires label `io.x-k8s.kind.cluster` to equal it. | `TestReview_KindSetterVerifiesClusterLabel` (wrong cluster, unlabeled container, empty expected name); `TestW4P10_E2_KindDockerSysctlSetter` updated |
| 4 DNS family parsing | `dnsLookupFamilies` parses every ConfigMap value as YAML (block, flow, JSON) and collects every `dns_lookup_family` key at any depth; invalid YAML or a non-scalar value yields `<unparsable>`. Preflight fails on absent (`""`) or `<unparsable>`, and on non-`V4_ONLY` unless dual stack is verified. E1 re-parses the rewritten data and fails closed if any non-`V4_ONLY` value remains (flow style cannot be rewritten line by line). The `has(` whitespace normalization lives in the model package (W4-P08 Revision 4). | `TestReview_DNSFamilyParsing` (flow, JSON, inline map, unparsable, `""` preflight, flow-style reconcile fails closed) |

Verification (2026-11-27): `go build`, `go vet`, `go test -race -count=1 ./internal/backend/kubernetes/bootstrap/...` PASS; `go test ./internal/conformance/...` PASS.

Handoff: W4-P10 must now pass `AllowPrivilegedInstall: true` for the E1 rewrite too, and construct `KindDockerSysctlSetter{ClusterName: "<kind cluster>"}`.

## Revision 4 (orchestrator, reviewer-prescribed)

Re-review REVISE: self-referencing YAML alias (`a: &x [*x]`) in the atenet-egress ConfigMap caused `fatal error: stack overflow` in `collectDNSFamilies`. Fix: on-path cycle detection, depth cap 256, node-visit budget 100000 (alias bombs), all fail closed as `<unparsable>`; every YAML document is decoded (later documents can no longer hide). Test: `TestReview_DNSFamilyAliasCycleAndMultiDoc`. `go test -race ./internal/backend/kubernetes/bootstrap/...`: ok. Not yet re-reviewed.
