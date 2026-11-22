---
id: "W0-P10"
wave: 0
title: "Production egress enforcement bake-off"
status: "complete"
priority: "critical"
dependencies:
  - "W0-P01"
agent:
  tier: "reasoning"
  role: "network-security-agent"
parallel_group: "gateway-spikes"
ownership:
  read:
    - "hack/spikes/egress/**"
    - "docs/roadmap/evidence/**"
  write:
    - "docs/roadmap/evidence/W0-P10-production-egress.md"
acceptance:
  - "Reference production enforcement stack is recommended."
  - "Direct-IP and DNS bypass behavior is tested."
  - "Credential injection behavior is tested."
  - "Unsupported protocols are explicit."
verification:
  - "kubectl get networkpolicy -A"
  - "go test ./..."
deliverables:
  - "docs/roadmap/evidence/W0-P10-production-egress.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P10 Production egress enforcement bake-off

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production egress enforcement bake-off.

## Tasks

1. Test Agent Substrate EgressPolicy and credential injection.
2. Evaluate whether Cilium or another CNI policy layer is additionally required.
3. Test FQDN, raw IP, DNS path, TLS passthrough/interception, HTTP method/path where available and non-HTTP limitations.
4. Define fail-closed behavior and required cluster capabilities.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Reference production enforcement stack is recommended.
- [x] Direct-IP and DNS bypass behavior is tested.
- [x] Credential injection behavior is tested.
- [x] Unsupported protocols are explicit.

## Verification

```bash
kubectl get networkpolicy -A
```
```bash
go test ./...
```

## Handoff

- **changed files**:
  - `hack/spikes/egress/README.md`
  - `hack/spikes/egress/workerpool.yaml`
  - `hack/spikes/egress/incluster-targets.yaml`
  - `hack/spikes/egress/actor-template.yaml`
  - `hack/spikes/egress/spike.sh`
  - `docs/roadmap/evidence/W0-P10-production-egress.md`
  - `docs/roadmap/wave-00/W0-P10-production-egress-enforcement-bake-off.md`
- **exact upstream versions/commits used**:
  - Baseline repository commit: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`
  - Agent Substrate `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`): `envoy-dataplane:v1.0.1@sha256:6f59332e4e45da4b1600cf1f0c2104c595d875b661be86b4b8c5b16603ad8191`, `atenet:v1.0.1@sha256:ccfa3265be2f45d5ffa7d86ffbe32fa0976426eb1fe1bb28dffbce451c1ea5d7`, `kubernetes-secrets:v1.0.1@sha256:46a2872c624c6e3af98984f1097d2205f012ea6c471516ac5189ceb3adef96e5`, `ateworker-gvisor:v1.0.1@sha256:fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a`
  - `kindest/kindnetd:v20260820-69b56db7`
  - `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`
- **commands run and results**:
  - `shellcheck -x hack/spikes/egress/*.sh`: exit `0`
  - `bash hack/spikes/egress/spike.sh`: exit `0` (all 2a–2f + CNI/NetworkPolicy tests passed inside live `4.19.0-gvisor` actor, full `w0-p10-egress` cleanup verified)
  - `kubectl --context kind-substrate get networkpolicy -A`: exit `0` (10 `ate-system` policies; zero leftover `w0-p10-egress` policies)
  - `go test -count=1 ./...`: exit `0` (`ok github.com/iMerica/kubeclaw/cmd/kubeclaw 0.400s`)
- **decisions made**:
  - Recommend Agent Substrate (`atunnel` + `atenet-egress` + `k8s-credential-provider`) paired with standard Kubernetes `NetworkPolicy` (for `WorkerPool` egress lockdown, `atenet-egress` RFC 1918/ClusterIP lateral restriction, and non-Substrate pods) as the default production enforcement stack.
  - Recommend running the `W0-P08` Browser Sandbox as an Agent Substrate Actor (or routing its egress through `atenet-egress`) so Cilium (`CiliumNetworkPolicy` `toFQDNs`) is not a mandatory dependency unless non-Substrate pods require FQDN allowlists.
  - Require the production policy compiler to fail closed on unsupported `ateapi/v1` `EgressPolicy` features (`**.domain`, explicit deny, HTTP method/path/query, IP/CIDR rules, non-53 UDP, non-TLS raw TCP, WebSocket over MITM, and non-header credential injection).
- **unresolved risks**:
  - `ate-controller` generates ingress-only `NetworkPolicy` for `WorkerPool` pods, and `atenet-egress` `resolved_address_filter` allows RFC 1918/ClusterIP targets; KubeClaw's Wave 4 controller must generate companion egress `NetworkPolicy` rules and enforce CNI `NetworkPolicy` preflight.
  - `EgressPolicy` updates experience up to `10s` cache lag in `atenet-egress` (`DefaultPolicyCacheTTL`) and `~5s` in `atunnel` DNS relay, and existing `tlsPassthrough` connections remain open until closed.
  - `W0-P03` (`sbx`) vs `W0-P10` (`ateapi/v1`) semantic differences (`**.domain`, explicit deny, method/path, CIDR, WebSocket) must be reconciled into the common portable policy subset in `W0-P11`.
- **follow-up phase IDs**: `W0-P11`, `W0-P12`, `W1-P04`, `W1-P05`, `W4-P06`, `W5-P06`
