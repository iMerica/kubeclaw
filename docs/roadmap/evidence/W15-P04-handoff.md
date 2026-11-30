# W15-P04 Handoff: Customer Validation and Deployment Evidence Pack

Date: 2026-11-29
Phase: `W15-P04`
Pinned OCE Commit: `139c81c2b30a4f5aa157afec986947cc7e58ec85`
Status: `complete`

## 1. Enterprise Evaluation Evidence Index

Every security, isolation, and operational claim links to executable evidence:
- **Architecture & Ownership**: `docs/OCE-INTEGRATION.md`, `docs/roadmap/DECISIONS.md` (`ADR-001`–`ADR-023`).
- **Pinned Bill of Materials**: `deploy/dependencies/compatibility-manifest.yaml` (zero `:latest`, immutable SHA-256 digests and OCE commit `139c81c2b30a4f5aa157afec986947cc7e58ec85`).
- **Private-Cloud Responsibility Matrix**: `docs/roadmap/evidence/W15-P02-handoff.md`.
- **Negative Security Proof**: `test/security/oce_boundary_negative_test.go`, `test/security/supplychain/supplychain_test.go`.
- **Upgrade, Skew & Rollback Proof**: `test/upgrade/load/oce_skew_upgrade_test.go`.
- **Concurrency & Overhead Measurement**: `test/stress/suspend_resume/oce_storm_test.go` (`50` concurrent agents / `250` transitions in `7.07ms` under `-race`, bridge overhead only).

## 2. Production Reference Demo Flow (Secure Agent Execution)

1. `kubeclaw doctor` — verifies cluster `certificates.k8s.io/v1beta1`, gVisor `release-20261102.0`, CNI `NetworkPolicy` enforcement, and pinned OCE commit `139c81c2b30a`.
2. `kubeclaw dev` — runs `openclaw.yaml` locally through minimal OCE -> Docker Sandbox (`sbx`) with default-deny egress and mediated GitHub/Anthropic credentials.
3. `kubeclaw deploy --dry-run` — computes `ComputePromotionDiff` confirming zero policy rewrite and blocking any non-portable local-only bindings.
4. `kubeclaw deploy` — admits immutable OCE `AgentRevision` -> `kubeclaw-agent-substrate` `ComputeDriver` -> gVisor Actor with SPIFFE-bound egress/credentials.

## 3. Design-Partner Discovery Checklist

1. Target cloud & Kubernetes version (confirm `certificates.k8s.io/v1beta1` + gVisor + enforcing CNI).
2. Corporate IdP (OIDC/SAML) and OCE namespace/RBAC mapping.
3. Secret store integration (K8s Secrets via ESO/Vault/KMS) and credential rotation cadence.
4. Required outbound allowlist (exact FQDNs + ports; verify zero raw-IP/DoH dependencies).
5. LLM provider(s) and rate-limit/allowlist requirements for Agentgateway `v1.7.0`.
6. OTLP telemetry destination and audit retention policy.

## 4. Verification Commands & Results

- `git diff --check`: clean.

## 5. Follow-up Phase IDs

- `W15-P05` (Upstream generic OCE improvements and minimize fork surface)
- `W15-P06` (OCE fusion release candidate gate)
