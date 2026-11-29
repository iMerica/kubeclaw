# W8-P07 Independent Security Review

Date: `2026-11-28`
Branch: `platform-runtime-overhaul`
Reviewer: Independent security review subagent (`W8-P07 Independent Security Reviewer`)

## Verdict

**PASS — Zero unresolved `Critical` or `High` blockers.**

All security invariants in `docs/roadmap/OVERVIEW.md` hold under automated negative, RBAC, and supply-chain tests. All remaining gaps are `Medium` or `Low` and are either explicitly accepted by owner ADR (`ADR-006`, `ADR-008`, `ADR-013`, `ADR-015`, `ADR-017`, `ADR-019`, `ADR-020`) or tracked as non-blocking backlog items in `docs/roadmap/evidence/W3-W4-backlog.md`.

## Automated Verification

```text
$ go test -race -count=1 ./test/security/...
ok  	github.com/iMerica/kubeclaw/test/security	1.496s
ok  	github.com/iMerica/kubeclaw/test/security/rbac	1.190s
ok  	github.com/iMerica/kubeclaw/test/security/supplychain	1.440s
```

## Severity-Ranked Findings

| ID | Area | Severity | Summary | Evidence / File | Status |
|---|---|---|---|---|---|
| SEC-01 | Egress bypass | Medium | Local `sbx` runtime does not enforce DNS rebinding after policy apply; pre-apply host resolution check only. | `docs/roadmap/DECISIONS.md` (ADR-015.3), `docs/roadmap/COMPATIBILITY.md` | Accepted-by-ADR |
| SEC-02 | Egress bypass | Medium | Local `sbx` forward-bypass cannot verify inner HTTP `Host` against TLS SNI (`NT-05` / C-09); explicitly recorded as capability gap. | `docs/roadmap/DECISIONS.md` (ADR-013), `test/security/offline_test.go` | Accepted-by-ADR |
| SEC-03 | Credential theft | Medium | Production Gateway token & model gateway key delivery deferred; Actor generates per-boot random tokens (fails closed: no client auth / model calls refused). | `docs/roadmap/DECISIONS.md` (ADR-017.1, ADR-020), `docs/roadmap/COMPATIBILITY.md` | Accepted-by-ADR |
| SEC-04 | Browser boundary | Medium | Production browser (`W4-P05`) excluded from W4-P10/W5-P07 live gates; when enabled, browser capability URL resides in snapshotted `openclaw.json` until config delivery lands. | `docs/roadmap/DECISIONS.md` (ADR-017.1, ADR-019), `test/security/cases.go` | Accepted-by-ADR |
| SEC-05 | Snapshot leakage | Medium | `NT-09` snapshot secret scan is recorded/non-gating; per-boot random tokens and `/dev/shm` enter `MEMORY` snapshots (durable provider secrets remain mediated and absent). | `docs/roadmap/DECISIONS.md` (ADR-017.1, ADR-017.2, ADR-020), `docs/roadmap/evidence/W3-W4-backlog.md` | Accepted-by-ADR |
| SEC-06 | RBAC / privilege boundaries | Medium | Upstream `ateworker-gvisor` pods run as `uid 0` with `NET_ADMIN`/`SYS_ADMIN`; mitigated by dedicated namespaces and mandatory CNI egress `NetworkPolicy`. | `docs/roadmap/DECISIONS.md` (ADR-006, ADR-008) | Accepted-by-ADR |
| SEC-07 | Installer & release trust | Medium | `scripts/web-install.sh` defaults `VERIFY_SIGNATURE=0` (cosign verification is opt-in via `--verify-signature`; SHA-256 checksum verification is always enforced; `release/verify.sh` enforces cosign unconditionally). | `scripts/web-install.sh`, `release/verify.sh` | Accepted (by design; opt-in cosign in bootstrapper) |
| SEC-08 | Installer & release trust | Low | `scripts/web-install.sh` `VERSION` regex `^[A-Za-z0-9._-]+$` permits `.`/`..` path segments; `release/verify.sh` checks `--sbom` for non-empty file rather than SPDX JSON structure. | `scripts/web-install.sh`, `release/verify.sh`, `docs/roadmap/evidence/W3-W4-backlog.md` | Tracked (backlog) |
| SEC-09 | Egress bypass | Low | `atenet-egress` 10s policy cache TTL delays revocation; production UDP egress lacks live probe (enforced by CNI `NetworkPolicy`). | `docs/roadmap/COMPATIBILITY.md`, `test/security/cases.go` | Tracked (backlog) |
| SEC-10 | Credential theft | Low | In-cluster model gateway endpoint uses `http://` (cleartext client key guarded by NetworkPolicy); `verifyExisting` skips `rejectForbiddenDefault` on pre-existing cluster Secrets. | `docs/roadmap/evidence/W3-W4-backlog.md` | Tracked (backlog) |
| SEC-11 | RBAC / privilege boundaries | Low | Custom `WorkerNamespacePrefix` not covered by protected-namespace check; `config/rbac/role.yaml` and CI workflows (`ci.yaml`, `ci-go.yaml`) pass strict least-privilege checks. | `config/rbac/role.yaml`, `test/security/rbac/rbac_test.go`, `docs/roadmap/evidence/W3-W4-backlog.md` | Tracked (backlog) |
| SEC-12 | Core invariants (1–6) | Low | Default-deny egress, raw IP/DoH/TCP-22/UDP/metadata/K8s-API/direct-provider blocking, mediated credential scoping, fail-closed compiler (`NT-03..NT-12`), and digest-pinned manifests with zero baseline security debt (`--no-sandbox`, `dangerouslyDisableDeviceAuth`, `changeme`) all verified by automated tests. | `test/security/offline_test.go`, `test/security/rbac/rbac_test.go`, `test/security/supplychain/supplychain_test.go` | Resolved |
