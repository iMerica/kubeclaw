# KubeClaw cluster IaC

Pulumi (TypeScript) code that provisions a Kubernetes cluster ready for KubeClaw on GCP (GKE Standard) or AWS (EKS), in three sizes: `small`, `medium`, `large`.

## Status (read first)

This IaC is **offline-validated only**. Unit tests, the policy pack and offline `pulumi preview` pass. It has **not** been applied to a real cloud account yet. Known gaps:

- Live validation on GCP and AWS (phases 3.6 and 4.6) is pending. Expect first-run surprises.
- The handoff gate depends on two upstream KubeClaw changes that are separate work:
  - **U1**: `kubeclaw deploy` cannot verify `net.ipv4.conf.all.proxy_arp` on non-kind clusters, so it exits 2 on a cloud cluster today.
  - **U2**: nothing installs Agent Substrate, and `kubeclaw deploy` exits 3 without `ate-system/ate-api-server`. There is no cluster-only preflight command.
  Until both land, a cloud cluster from this IaC cannot reach a green `kubeclaw deploy`. The readiness gate is the IaC-side verify in `scripts/handoff.sh`.
- `aws.caBundlePem` and `gcp.caBundlePem` default to the public root CAs for the object-store endpoint (Amazon Trust Services, Google Trust Services; see `ca-roots.ts` in each provider). Override only for a private endpoint or proxy.
- Some EKS add-on version pins are unverified for Kubernetes 1.37 (`aws-ebs-csi-driver`, `eks-pod-identity-agent`). Override with `aws.addonVersions` if the first run rejects them.
- Node counts and machine shapes per size are provisional until calibrated against the scale harness.
- Prices in [COSTS.md](COSTS.md) are estimates, not quotes.

## What this is (and is not)

The IaC creates the cloud side: network, managed control plane (Kubernetes 1.37), node pools, a default storage class, node prep (`proxy_arp`), and an object-store bucket with credentials published as an in-cluster Secret and CA ConfigMap.

It **stops at a ready cluster**. It does not install Agent Substrate, Agentgateway, OTel, gVisor configuration or any KubeClaw component, and it does not create `KubeClawWorkload` manifests. Those belong to the `kubeclaw` CLI. It also does not enable a cloud's managed versions of those components, and it never creates `ate-system`, `kubeclaw-workers` or the `kubeclaw` namespaces.

The flow:

```
pulumi up  ->  iac/scripts/handoff.sh  ->  [Agent Substrate install, not done by IaC]  ->  kubeclaw deploy --dry-run  ->  kubeclaw deploy
```

## Choose a size

| Size | Topology | System pool | Worker pool |
|---|---|---|---|
| `small` | zonal, one zone | 1 node, 4 vCPU / 16 GiB | 1 to 2 nodes, 4 vCPU / 16 GiB |
| `medium` | regional, three zones | 3 nodes, 4 vCPU / 16 GiB | 2 to 6 nodes, 8 vCPU / 32 GiB |
| `large` | regional, three zones | 3 nodes, 8 vCPU / 32 GiB | 3 to 20 nodes, 16 vCPU / 64 GiB |

Source: `pulumi/src/sizes.ts` (provisional). Machine types per cloud are in `pulumi/src/providers/*/machines.ts`. `large` can opt into a Spot worker pool with `workerSpot: true` in `kubeclaw:cluster`. It is off by default because preemption can destroy live sessions. Cost estimates for all six cloud and size combinations are in [COSTS.md](COSTS.md). Treat them as rough.

GKE Autopilot and EKS Fargate are not supported (KubeClaw needs privileged pods).

## Prerequisites

- Node.js 24 or newer and npm (`pulumi/package.json` requires `>=24`).
- Pulumi CLI.
- `kubectl`, `jq` (required by `scripts/handoff.sh`). `yq` is optional (YAML output of the handoff file; JSON otherwise).
- GCP: `gcloud` and `gke-gcloud-auth-plugin` (the generated kubeconfig uses it), plus application default credentials (`gcloud auth application-default login`).
- AWS: AWS CLI and working credentials (profile, SSO or env vars). The generated kubeconfig calls `aws eks get-token`.
- The `kubeclaw` CLI (see the repository root README). Use a build from this repository: older releases may lack `deploy` and `uninstall`.
- Quotas: enough regional vCPU quota for the size you pick (see COSTS.md assumptions and `sizes.ts` for node counts at max scale). GCP needs C3 CPUs, AWS needs On-Demand standard vCPUs for `m7i`. Request increases before `large`.
- Permissions to create networks, clusters, IAM roles and buckets in the target project or account.

Install dependencies once:

```sh
cd iac/pulumi
npm ci
```

Optional offline check that needs no cloud access (fake credentials, temporary local backend, never runs `up`):

```sh
npm run preview:offline -- small gcp
npm run preview:offline -- small aws
```

Arguments are `<size> <cloud>`. `npm run check` runs typecheck, lint, unit tests and the policy pack.

## State backend and secrets

The stack state and the object-store credentials (a Pulumi secret) live in the Pulumi backend. The backend is chosen at login time. Pulumi Cloud works but is not required.

Single operator, local files:

```sh
pulumi login file://~/.kubeclaw-iac
export PULUMI_CONFIG_PASSPHRASE='choose-a-passphrase'   # env var only, never write it to a file
```

Team, bucket backend:

```sh
pulumi login gs://<bucket>      # or s3://<bucket>
```

Pick the secrets provider when you create the stack: `--secrets-provider=passphrase` for the local case, or `gcpkms://...` or `awskms://...` for a team. Back up the state and the passphrase. Losing either means losing control of the cluster stack.

## Quickstart: GKE

```sh
cd iac/pulumi
gcloud auth application-default login
pulumi stack init gcp-small --secrets-provider=passphrase
cp Pulumi.gcp-small.yaml.example Pulumi.gcp-small.yaml
```

Edit `Pulumi.gcp-small.yaml` (it is gitignored). The stack name must match the example: `gcp-small`, `gcp-medium` or `gcp-large`. Replace every `PLACEHOLDER` and set at least:

- `gcp:project` and `kubeclaw:cluster.gcp.project`: your GCP project id.
- `kubeclaw:cluster.gcp.controlPlane.authorizedNetworks`: **required** for the default `public-authorized` mode. List your workstation or CI egress as `/32` CIDRs. `0.0.0.0/0` is rejected.
- `kubeclaw:cluster.region` and `zones` (must match `gcp:region`).
- `kubeclaw:cluster.gcp.caBundlePem`: optional override. Defaults to the Google Trust Services roots GTS Root R1-R4 for `storage.googleapis.com`.

Then:

```sh
pulumi preview
pulumi up
../scripts/handoff.sh gcp-small
```

`pulumi up` creates billable resources. Read [COSTS.md](COSTS.md) first.

## Quickstart: EKS

```sh
cd iac/pulumi
pulumi stack init aws-small --secrets-provider=passphrase
cp Pulumi.aws-small.yaml.example Pulumi.aws-small.yaml
```

Edit `Pulumi.aws-small.yaml` (gitignored). Stack names: `aws-small`, `aws-medium`, `aws-large`. Replace every `PLACEHOLDER` and set at least:

- `kubeclaw:cluster.aws.accountId`: your 12-digit account id.
- `kubeclaw:cluster.aws.adminPrincipalArn`: **required**. The IAM user or role that becomes cluster-admin. The cluster creator is not made admin automatically.
- `kubeclaw:cluster.aws.endpointAccessCidrs`: **required** while the public endpoint is on. Your workstation or CI egress as `/32` CIDRs. `0.0.0.0/0` is rejected. Alternatively set `endpointPublicAccess: false` for a private-only endpoint (you then need network access to the VPC).
- `kubeclaw:cluster.aws.caBundlePem`: optional override. Defaults to Amazon Root CA 1-4 plus Starfield Services Root G2 for the regional S3 endpoint.
- Optional: `aws.bucketName` if the default `kubeclaw-aws-<size>-snapshots-<accountId>` collides.

Then:

```sh
pulumi preview
pulumi up
../scripts/handoff.sh aws-small
```

The CNI is the AWS VPC CNI with NetworkPolicy enforcement. The handoff verify runs a negative-egress probe to confirm it enforces.

EKS also gets the Kubernetes Cluster Autoscaler (Helm chart 9.61.0, app v1.37.0) in `kube-system`, so worker groups scale on pending pods. It is cluster infrastructure owned by this IaC, not a KubeClaw component. It authenticates with EKS Pod Identity and may only scale this stack's node group ASGs (tag `k8s.io/cluster-autoscaler/<stack>=owned`). GKE uses its built-in autoscaler.

The transient node-prep taint is `startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep=pending:NoSchedule`, a key the upstream Cluster Autoscaler ignores when building node templates. GKE's built-in autoscaler is expected to behave the same, but Google's docs do not mention the prefix, so this is unconfirmed until the live GKE run.

## Handoff to KubeClaw

`scripts/handoff.sh <stack>` reads the stack outputs and writes, with mode 0600 in a 0700 directory:

- `~/.kubeclaw/clusters/<stack>.kubeconfig` (exec auth plugin, no long-lived token)
- `~/.kubeclaw/clusters/<stack>.yaml` (the `ClusterHandoff` file: cloud, region, zones, CNI, default StorageClass, object-store references, node pools; no secret values)

Then it runs the IaC-side verify with `kubectl` only:

1. server version 1.37 or newer, and `certificates.k8s.io` serves `podcertificaterequests` and `clustertrustbundles`;
2. every node has annotation `kubeclaw.ai/proxy-arp=1` and no `startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep` taint;
3. exactly one default StorageClass;
4. a throwaway-namespace CNI negative-egress probe (skip with `--skip-cni-probe`);
5. the object-store Secret and CA ConfigMap exist in `kubeclaw-iac-system` (no live bucket call).

Options: `--out-dir DIR`, `--pulumi-dir DIR`, `--skip-cni-probe`, `--no-verify`. The CNI probe pulls `busybox` (override with `BUSYBOX_IMAGE`).

`kubeclaw doctor` does not check a bare cluster (without flags it is the local Docker diagnostic, and `doctor --deployed` needs a deployed workload), so the verify above is the readiness gate until upstream ask U2 lands.

After the verify passes, the script prints the next commands. Agent Substrate must be installed first (not done by the IaC and no `kubeclaw` command does it today):

```sh
KUBECONFIG=~/.kubeclaw/clusters/<stack>.kubeconfig kubeclaw deploy --context <context> --dry-run -f workload.yaml
KUBECONFIG=~/.kubeclaw/clusters/<stack>.kubeconfig kubeclaw deploy --context <context> -f workload.yaml
```

The context name is printed by the script and stored in the handoff file. Write `workload.yaml` as described in the repository root README.

## Destroy

Remove KubeClaw first, then the cluster. Order matters: destroying the cluster with workloads and cloud-created disks or load balancers still attached can leave orphaned resources that block VPC deletion.

```sh
KUBECONFIG=~/.kubeclaw/clusters/<stack>.kubeconfig kubeclaw uninstall   # uses the current context; add --dry-run to preview
cd iac/pulumi
pulumi destroy --stack <stack>
```

Protections to know about:

- `medium` and `large` clusters have deletion protection on by default. Set `deletionProtection: false` under `gcp` or `aws` in the stack config and run `pulumi up` before `destroy`.
- The snapshot bucket has `forceDestroy` on for `small` only. For `medium` and `large` empty the bucket yourself before destroy, or the bucket deletion fails.
- Delete the local handoff files in `~/.kubeclaw/clusters/` when you are done. They hold access to the cluster.

After `destroy`, confirm in the cloud console that no disks, load balancers, NAT gateways or buckets remain, so you stop paying for them.

## Troubleshooting

Each row maps a preflight check (as coded in `internal/backend/kubernetes/bootstrap/preflight.go`) to the likely IaC-side cause. The IaC owns rows 1, 5, 7 and 8, and its machine types keep row 9 green. The rest are KubeClaw or Agent Substrate responsibilities, listed so you know not to look in the IaC.

| Preflight check | Typical failure | Likely IaC cause | What to do |
|---|---|---|---|
| `certificates-v1beta1-api` | `podcertificaterequests` or `clustertrustbundles` not served | Cluster is older than 1.37, or on a GKE channel that does not offer 1.37 | Check `k8sVersion: "1.37"` in the stack config. On GKE 1.37 needs the Rapid channel or an explicit version. Run `kubectl api-resources --api-group=certificates.k8s.io`. On EKS, 1.34 to 1.36 are rejected by the policy pack. |
| `substrate-trust-bundles` | trust bundle missing | Not an IaC issue: Agent Substrate not installed | Install Agent Substrate (outside the IaC, see U2). |
| `substrate-control-plane` | `ate-api-server`, `ate-controller`, `atenet-egress` or `atelet` not ready | Not an IaC issue unless pods are pending: check node sizes (GKE needs `c3-standard-4` or larger) and that nodes have no leftover `startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep` taint | `kubectl get pods -n ate-system`, `kubectl describe node`. |
| `gvisor-sandboxconfig` | `SandboxConfig gvisor-default` or WorkerPool not resolved | Not an IaC issue. Privileged pods must be allowed (no Autopilot, no Fargate) | Confirm the cluster is GKE Standard or EKS with managed node groups. |
| `node-proxy-arp` | nodes fail, or "could not be read" | Node-prep DaemonSet `kubeclaw-node-prep` not running, or the startup taint was not cleared. Also: today `kubeclaw` can only verify this on kind (upstream ask U1), so it fails on cloud clusters regardless | `kubectl -n kubeclaw-iac-system get ds`, then check `kubeclaw.ai/proxy-arp` node annotations. The verify in `handoff.sh` is the reliable check. |
| `egress-dns-lookup-family` | `dns_lookup_family` not `V4_ONLY` | Not an IaC issue (KubeClaw bootstrap rewrites it) | Re-run the KubeClaw side. |
| `cni-networkpolicy-enforcement` | probe pod can still connect, or probe times out | GKE: Dataplane V2 not enabled. EKS: VPC CNI NetworkPolicy not enabled or add-on version mismatch. Probe pods need an untainted schedulable node and image pull from `docker.io` | Re-run `scripts/handoff.sh <stack>` for the probe output. Check NAT and node egress for image pulls. |
| `storage-class` | No default StorageClass, or more than one | Baseline storage was not applied, or the cloud default was not demoted | Run `kubectl get sc` and confirm exactly one class is marked `(default)`. EKS: `gp3` with `ebs.csi.aws.com`. GKE: `standard-rwo` with `pd.csi.storage.gke.io`, with the cloud default class demoted. If not, re-run `pulumi up` to apply the IaC baseline storage. |
| `node-architecture` | A node is not `linux` and `amd64` or `arm64` | Not expected from the IaC, which only provisions amd64 instance types | `kubectl get nodes -L kubernetes.io/os,kubernetes.io/arch`. Remove any node pool you added by hand with another OS or architecture. |

Other common problems:

| Symptom | Likely cause | Action |
|---|---|---|
| `pulumi up` fails config validation | A `PLACEHOLDER` left in the stack file, `authorizedNetworks` or `endpointAccessCidrs` empty or `0.0.0.0/0`, missing `aws.adminPrincipalArn` | Re-read the example file comments. Run `pulumi preview` first. |
| Policy pack violation | An invariant was broken (for example an unsupported Kubernetes version or a public bucket) | Read the violation text. Do not disable the pack. |
| `kubectl` cannot authenticate | Missing `gke-gcloud-auth-plugin`, or the AWS identity is not `aws.adminPrincipalArn` | Install the plugin, or use the admin principal. |
| `kubectl` times out | Your IP is not in the authorized CIDRs | Update the CIDR list and run `pulumi up`. |
| EKS add-on version rejected | Unverified 1.37 add-on pin | `aws eks describe-addon-versions --kubernetes-version 1.37 --addon-name <name>`, then set `aws.addonVersions`. |
| Object-store TLS errors later | Custom `caBundlePem` override, or a proxy re-signing TLS | Remove the override to use the default public roots, or set the proxy's roots, and re-apply. |
| `kubeclaw deploy` exits 3 | No Agent Substrate (`ate-api-server`) | Expected until U2 lands. |
| `kubeclaw deploy` exits 2 on prep | Cannot verify node settings on non-kind clusters | Expected until U1 lands. |

## Bring your own cluster

If you do not use this IaC, your cluster must provide all of the following (authoritative checker: `internal/backend/kubernetes/bootstrap/preflight.go`):

1. Kubernetes 1.37 or newer with `certificates.k8s.io` serving `PodCertificateRequest` and `ClusterTrustBundle` (and the trust bundle projection feature).
2. A CNI that enforces `NetworkPolicy`. KubeClaw runs an active default-deny probe, so the CNI name does not matter, behavior does.
3. `net.ipv4.conf.all.proxy_arp=1` on every node, system pool included.
4. Privileged pods allowed for the `atelet` DaemonSet and the gVisor worker pool. This rules out GKE Autopilot and EKS Fargate.
5. Exactly one default CSI StorageClass. KubeClaw defaults reference `standard-rwo` and `pd.csi.storage.gke.io`, which are GKE-specific today (upstream ask U4).
6. An HTTPS S3-compatible object store reachable with path-style SigV4, static keys from a Secret and an explicit CA bundle.
7. Agent Substrate installed (outside this IaC).
8. At least one untainted, schedulable node, and image pulls from `docker.io` (the CNI probe uses `busybox`).

Docker Desktop Kubernetes is rejected.
