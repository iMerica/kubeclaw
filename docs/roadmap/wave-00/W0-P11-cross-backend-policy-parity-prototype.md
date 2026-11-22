---
id: "W0-P11"
wave: 0
title: "Cross-backend policy parity prototype"
status: "complete"
priority: "critical"
dependencies:
  - "W0-P03"
  - "W0-P10"
agent:
  tier: "reasoning"
  role: "policy-architecture-agent"
parallel_group: "policy-parity"
ownership:
  read:
    - "hack/spikes/policy-parity/**"
    - "docs/roadmap/evidence/**"
  write:
    - "hack/spikes/policy-parity/**"
    - "docs/roadmap/evidence/W0-P11-policy-parity.md"
acceptance:
  - "One policy produces equivalent intended outcomes in both backends."
  - "Any semantic mismatch is documented."
  - "Portable API recommendations are concrete."
verification:
  - "go test ./..."
deliverables:
  - "hack/spikes/policy-parity/**"
  - "docs/roadmap/evidence/W0-P11-policy-parity.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P11 Cross-backend policy parity prototype

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Cross-backend policy parity prototype.

## Tasks

1. Define a minimal backend-neutral policy document.
2. Compile it manually or with spike code into Docker and production rules.
3. Run the same allow/deny cases against both.
4. Identify the portable semantic intersection and backend-only capabilities.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] One policy produces equivalent intended outcomes in both backends.
- [x] Any semantic mismatch is documented.
- [x] Portable API recommendations are concrete.

## Verification

```bash
go test ./...
```

## Handoff

- **Changed files**:
  - `hack/spikes/policy-parity/policy.yaml`
  - `hack/spikes/policy-parity/unsupported-policies.yaml`
  - `hack/spikes/policy-parity/compiler.go`
  - `hack/spikes/policy-parity/main.go`
  - `hack/spikes/policy-parity/compiler_test.go`
  - `hack/spikes/policy-parity/workerpool.yaml`
  - `hack/spikes/policy-parity/actor-template.yaml`
  - `hack/spikes/policy-parity/run-parity.sh`
  - `hack/spikes/policy-parity/README.md`
  - `docs/roadmap/evidence/W0-P11-policy-parity.md`
  - `docs/roadmap/wave-00/W0-P11-cross-backend-policy-parity-prototype.md`
- **Exact upstream versions/commits used**:
  - Baseline repository commit: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`
  - `sbx`: `v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`), `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4`
  - Agent Substrate: `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`) on `kind-substrate`
  - OpenClaw image: `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`
- **Commands run and results**:
  - `shellcheck -x hack/spikes/policy-parity/*.sh`: exit `0`
  - `go test -count=1 ./...`: `ok github.com/iMerica/kubeclaw/cmd/kubeclaw 0.389s`, `ok github.com/iMerica/kubeclaw/hack/spikes/policy-parity 0.137s`
  - `KUBE_CONTEXT=kind-substrate KUBECTL_ATE=/tmp/kubectl-ate ./hack/spikes/policy-parity/run-parity.sh`: exit `0`, `ALL 14 PARITY ASSERTIONS PASSED!` (plus 9 negative compiler cases verified)
  - Post-cleanup verified: `sbx ls` empty, `sbx secret ls` empty, `sbx policy ls --wide` baseline `default-deny-all`, `w0-p11-parity` namespace/atespace deleted, `k8s-credential-provider-namespace-policy` restored to `policies: []`
- **Decisions made**:
  - Implemented the prototype compiler in Go (`hack/spikes/policy-parity/`) within the root Go module so `go test ./...` directly executes unit and negative capability tests with zero `go.mod` modifications.
  - Defined the portable semantic intersection as `network.default: deny`, exact DNS hosts and leftmost single-label `*.domain` wildcards with explicit ports, `https`/`http`/`tls` protocols, and HTTP header-only `mediated` credential injection; all non-portable intents (`**.domain`, explicit `deny`, HTTP `method`/`path`/`query`, IP/CIDR literals, `udp`, WebSocket over MITM, query/body credential injection) fail closed with `ErrCapability` (exit code `2`).
- **Unresolved risks**:
  - `sbx` plain `https` rules without L7 filters or custom secrets use `forward-bypass` (no inner `Host` check), diverging from `atenet-egress` `https` MITM unless Wave 3 opts into L7 `--method ANY --path '/**'` (which breaks `--noproxy '*'` clients).
  - `atenet-egress` `v1.0.1` configures `dns_lookup_family: ALL` in `egress_dns_cache`; on IPv4-only clusters (`kind-substrate`), dual-stack destinations (`example.com`) can hit `503 UF` (`immediate_connect_error:_Network_is_unreachable` on IPv6 `AAAA`) even though policy allows the request.
- **Follow-up phase IDs**:
  - `W0-P12`, `W1-P04`, `W1-P05`, `W5-P06`, `W5-P07`
