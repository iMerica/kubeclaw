# Operator Guide

Day-1 and day-2 workflows use the `kubeclaw` CLI against the stable `OpenClaw` contract. For debugging beneath the abstraction layer, see [Advanced Backend Operations](ADVANCED.md).

## Day-1: Preflight and Deploy

Need a cluster first? See [Cluster IaC](../../iac/README.md) for GKE, EKS and AKS provisioning (alpha, not yet validated on a live cloud).

1. **Run preflight checks** before deploying to verify sandbox, certificate, and networking capabilities:

   ```bash
   kubeclaw doctor
   ```

   If required capabilities are missing (for example, Docker Desktop Kubernetes lacking `PodCertificateRequest`, `ClusterTrustBundle`, and `runsc`), `doctor` and `deploy` fail closed with remediation guidance.

2. **Start locally** to validate your manifest and policy:

   ```bash
   kubeclaw dev
   ```

3. **Promote to Kubernetes** by setting `spec.runtime.target: kubernetes` and deploying:

   ```bash
   kubeclaw deploy
   ```

## Day-2: Inspect, Upgrade, and Tear Down

```bash
# Check workload, backend, and policy status
kubeclaw status

# Stream workload logs
kubeclaw logs

# Attach to a running OpenClaw instance
kubeclaw connect

# Run a pinned upgrade (with rollback on failure)
kubeclaw upgrade

# Tear down resources (retains persistent state by default)
kubeclaw uninstall
```

## Troubleshooting

| Symptom | Cause | Action |
|---|---|---|
| Exit code `2` (`ErrCapability`) | Manifest requests a capability the target backend cannot enforce (e.g., CIDR egress, explicit deny on Kubernetes, or `expose: gateway` without local gateway). | Remove the unsupported rule, switch target, or (for local direct model calls) explicitly opt into the audited unsafe escape hatch. |
| Preflight fails on cluster | Cluster lacks `certificates.k8s.io/v1beta1` (`PodCertificateRequest`, `ClusterTrustBundle`), gVisor (`runsc`), or CNI `NetworkPolicy` enforcement. | Run `kubeclaw doctor` for the exact missing prerequisite. Do not use Docker Desktop Kubernetes (`rejected`). |
| Outbound HTTPS request blocked | Host is not in `spec.network.allow`, or request uses raw IP, DoH, UDP, or metadata IP. | Run `kubeclaw policy check <host>` and `kubeclaw allow <host>` if the destination is intended. |
| Production client auth / model calls refused | Per-boot random Gateway and model gateway tokens (ADR-020) are active until SPIFFE-authenticated token delivery lands. | Expected fail-closed behavior in current `proven-smoke` state; see [`COMPATIBILITY.md`](../roadmap/COMPATIBILITY.md). |
| Production browser unavailable | `W4-P05` production browser is excluded from the current live gate (ADR-019). | Run with `tools.browser: false` on Kubernetes until `W4-P05` is gated. |
