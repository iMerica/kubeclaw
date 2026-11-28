# Waves 3-4 non-blocking backlog (ADR-017)

Non-blocking review findings and deferred items. Not required for W3/W4 completion.

## Deferred by ADR-017
- ADR-016 item 4 config delivery endpoint and in-image fetch agent; `/dev/shm` content enters MEMORY snapshots (needs a pre-suspend wipe hook or upstream tmpfs volume).
- Production browser capability URL at rest in snapshotted openclaw.json until config delivery lands.

## Local (W3)
- Browser-sandbox inspect decode should require `secrets`/`host_mounts` keys present.
- Preflight wildcard check misses `0.0.0.0/0` and `::/0`.
- `forbiddenBrowserAllow` misses bracketed IPv4-mapped and numeric loopback forms.
- `ValidateCDPURL` should require the `/s/kc-ph-<64hex>/` path when the browser is enabled.
- Docker Hub pull window for the browser sandbox; Chromium trust of the sbx proxy CA for HTTPS.
- DNS rebinding after apply and wildcard subdomains are not checked (ADR-015 gap).

## Production (W4)
- Key-tampering residual in model gateway ConfigMap (RBAC + reconcile on drift).
- `ManifestOptions.EgressPodLabels` accepts any label map.
- 40-bit atespace hash (`sum[:5]`) in substrate/network/credential; widen together.
- Namespace-policy reload convergence; 10s `atenet-egress` cache TTL delays revocation.
- Custom `WorkerNamespacePrefix` not covered by protected-namespace check.
- ateapi SecurityContext cannot carry runAsUser/readOnlyRootFilesystem (upstream).
- Conformance `StatusRollup` should be target-aware (W2-P07); currently skipped on Kubernetes.
- Vertex provider needs `projectId` wiring.
