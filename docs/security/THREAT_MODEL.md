# KubeClaw Threat Model

KubeClaw assumes that the OpenClaw workload, its tools, browser content, and any code it executes can be hostile.

## Assets to Protect

- **Local host** when running with `target: local`.
- **Kubernetes nodes and cluster control plane** when running with `target: kubernetes`.
- **Neighboring tenants and sessions.**
- **Durable credentials and model provider API keys.**
- **User workspace and OpenClaw durable state.**
- **Policy configuration and audit trail.**

## Out of Scope

- A malicious cluster administrator.
- A compromised hypervisor or Kubernetes control plane.
- Nation-state compromise of upstream build systems beyond pinned digests, checksums, and cosign verification.
- Data loss prevention for data the user explicitly authorizes OpenClaw to read and send to an allowed host.

## Trust Boundaries

| Boundary | Local (`target: local`) | Production (`target: kubernetes`) |
|---|---|---|
| **Workload isolation** | Docker Sandbox (`sbx v0.54.0`) microVM | Agent Substrate `v1.0.1` `Actor` inside `ateworker-gvisor` (`runsc` `release-20261102.0`, `systrap`) |
| **Network egress** | `sbx` host egress proxy (default-deny) | `atenet-egress` (Envoy + `ext-proc`) + mandatory CNI `NetworkPolicy` defense in depth |
| **Credential boundary** | `sbx` host credential proxy | `k8s-credential-provider` at the egress PEP |
| **Model governance** | Fail-closed (no local gateway; direct provider calls require audited unsafe escape hatch) | Agentgateway `v1.7.0` (direct provider egress blocked) |
| **Installer & supply chain** | SHA-256 checksums enforced by `scripts/web-install.sh`; cosign opt-in via `--verify-signature` (`release/verify.sh` enforces cosign unconditionally) | Digest-pinned (`@sha256:`) images and charts; least-privilege RBAC (`config/rbac/role.yaml`) |

## Failure Semantics

KubeClaw fails closed across every security plane:

- **Missing sandbox or cluster prerequisites:** preflight rejects the target (for example, Docker Desktop Kubernetes fails closed because it lacks `PodCertificateRequest`, `ClusterTrustBundle`, and `runsc`).
- **Unsupported policy capability:** returns `ErrCapabilityUnsupported` (CLI exit code `2`) rather than dropping or weakening the rule.
- **Egress or credential proxy failure:** outbound requests are denied; they never fall back to direct egress.
- **Release verification failure:** `scripts/web-install.sh` aborts on checksum mismatch (and signature mismatch when `--verify-signature` is enabled).

## Known Limitations and Accepted Gaps

Every known gap from the independent security review ([`W8-P07`](../roadmap/evidence/W8-P07-security-review.md)) is listed below:

1. **Local DNS rebinding (`SEC-01`, ADR-015.3):** Local `sbx` checks host resolution pre-apply and does not enforce DNS rebinding after policy apply.
2. **Local forward-bypass SNI/Host check (`SEC-02`, C-09 / ADR-013):** Local `sbx` cannot verify inner HTTP `Host` against TLS SNI on forward-bypass; Kubernetes `atenet-egress` enforces this check.
3. **Production token delivery deferred (`SEC-03`, ADR-017.1 / ADR-020):** Production `Actor` generates per-boot random Gateway and model gateway tokens in process memory. No client can authenticate and model calls are refused (fail closed) until token delivery lands.
4. **Production browser not yet gated (`SEC-04`, ADR-019):** `W4-P05` remains at `review` and is excluded from the `W4-P10` and `W5-P07` live gates. When enabled, the browser capability URL currently sits in `openclaw.json` on the snapshotted state mount (per-workload scope, rotated on broker restart).
5. **Snapshot secret scan non-gating (`SEC-05`, ADR-017.2):** `NT-09` snapshot scanning is recorded but non-gating. Durable provider credentials stay mediated and absent from snapshots, while per-boot random tokens and `/dev/shm` enter `MEMORY` snapshots.
6. **Upstream `ateworker-gvisor` pod privileges (`SEC-06`, ADR-006 / ADR-008):** Upstream `ateworker-gvisor` pods run as `uid 0` with `NET_ADMIN`/`SYS_ADMIN` to manage gVisor sandboxes; mitigated by dedicated worker namespaces and mandatory CNI `NetworkPolicy`.
7. **Policy revocation cache TTL (`SEC-09`):** `atenet-egress` has a 10-second policy cache TTL, which can delay egress revocation by up to 10 seconds.
8. **Production UDP egress probe (`SEC-09`):** Blocked by CNI `NetworkPolicy`, but lacks a live automated probe in `W5-P07`.
