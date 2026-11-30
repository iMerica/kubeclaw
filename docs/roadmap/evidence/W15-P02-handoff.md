# W15-P02 Handoff: Supported Private-Cloud Deployment Profile

Date: 2026-11-29
Phase: `W15-P02`
Pinned OCE Commit: `139c81c2b30a4f5aa157afec986947cc7e58ec85`
Status: `complete`

## 1. Reference Private-Cloud Topology

- **Primary Reference Cloud**: **GKE Standard** (`v1.35+` with `certificates.k8s.io/v1beta1` `PodCertificateRequest`/`ClusterTrustBundle`, GKE Sandbox `gvisor`, Dataplane V2 enforcing `NetworkPolicy`).
- **AWS EKS / Azure AKS**: Explicitly marked `portability-pending` until `certificates.k8s.io/v1beta1` and `gvisor` `systrap` pass `kubeclaw doctor` preflight; never marketed as proven-parity until gated.
- **Core Stack**: Pinned OCE (`occ-api`, `occ-worker`, `postgres`) + KubeClaw `kubeclaw-agent-substrate` `ComputeDriver` + Agent Substrate `v1.0.1` + gVisor `release-20261102.0` + Agentgateway `v1.7.0` + OTLP collector.

## 2. Operational Responsibility Boundary

| Domain | Customer / Platform Team Owns | KubeClaw + OCE Owns |
|---|---|---|
| **Cluster & Nodes** | VPC, Kubernetes control plane, node pools, GKE Sandbox / CNI enablement, `proxy_arp` sysctl | Fail-closed preflight verification (`kubeclaw doctor`) |
| **Ingress & TLS** | External HTTPS load balancer / BYO Gateway API + DNS + TLS certificates | Internal `atenet-router` routing & SPIFFE mTLS |
| **Identity & RBAC** | Corporate IdP (OIDC/SAML) + OCE role assignments | OCE `IAMDriver` authorization + KubeClaw non-spoofable SPIFFE propagation |
| **Secrets** | Secret store (K8s Secrets populated via ESO/Vault/KMS) + rotation schedule | OCE `SecretDriver` scoping + KubeClaw runtime mediation (`k8s-credential-provider` / Agentgateway) |
| **Storage & Backup** | Managed PostgreSQL (OCE), S3/GCS bucket (Substrate snapshots), CSI StorageClass | 4-tier persistence mapping, canonical volume names, zero-secret snapshot invariant |
| **Network Egress** | Corporate firewall / NAT egress | Default-deny `atunnel`/`atenet-egress` + CNI `NetworkPolicy` |
| **Observability** | External OTLP backend (Grafana/Datadog/ClickStack) | OTLP emission (`gen_ai.*`) + correlated OCE audit provenance |
| **Upgrades** | Cluster/node upgrades + scheduled maintenance windows | Pinned compatibility manifest, version-skew preflight, reversible revision rollbacks |

## 3. Verification Commands & Results

- `git diff --check`: clean.

## 4. Follow-up Phase IDs

- `W15-P03` (Publish the OCE integration and boundary documentation)
- `W15-P04` (Create customer validation and deployment evidence pack)
