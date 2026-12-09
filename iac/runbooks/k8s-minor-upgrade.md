# Runbook: Kubernetes minor upgrade

Moves the control plane and node pools of a stack to a newer Kubernetes minor version.

> **Verified live: pending (3.6/4.6).** Written offline. Every step that touches a real cluster is unverified until the live runs.

## When to use

- A new Kubernetes minor is available on your cloud and you want it.
- The cloud is about to end support for your current minor.

Do not go below 1.37. The IaC targets 1.37 and newer only (the policy pack rejects older versions on EKS; GKE below 1.37 is an unsupported expert override).

## Prerequisites

- A healthy stack: `iac/scripts/handoff.sh <stack>` passes before you start.
- Pulumi login and passphrase or KMS access for the stack (see `iac/README.md`, "State backend and secrets").
- A maintenance window. Surge upgrades keep capacity, but sessions on a replaced node are rescheduled and may restart.
- Back up the stack state first: `pulumi stack export --file stack-<stack>.json --stack <stack>` (the file lacks secrets unless you add `--show-secrets`, which you should not do for a backup left on disk).

## 1. Check KubeClaw compatibility first

KubeClaw pins its component versions and required Kubernetes APIs in `deploy/dependencies/compatibility-manifest.yaml`. The manifest does not name a Kubernetes minor. It lists required APIs (`certificates.k8s.io/v1beta1` `podcertificaterequests` and `clustertrustbundles`, `networking.k8s.io/v1` `networkpolicies`). So:

1. Read the Agent Substrate release notes for the target minor. Agent Substrate on GKE requires 1.37 or newer on the control plane and every node pool.
2. Confirm the target minor still serves those APIs. On a scratch or existing cluster: `kubectl api-resources --api-group=certificates.k8s.io`.
3. Validate the manifest with the CLI: `kubeclaw upgrade --dry-run --manifest deploy/dependencies/compatibility-manifest.yaml`.

Stop here if any check fails.

## 2. Check cloud availability

- GKE: confirm the target minor is on your release channel. The IaC uses the Rapid channel for 1.37 and newer. Check with `gcloud container get-server-config --location <region>` (gcloud is not installed on the authoring machine, so this syntax was checked against Google's documentation only).
- AKS (syntax checked against Microsoft docs only, verified live: pending): `az aks get-versions -l <region> -o table` lists versions, and `az aks get-upgrades -g kubeclaw-<stack> -n <cluster> -o table` lists upgrade paths. AKS does not allow skipping a minor version.
- EKS: `aws eks describe-cluster-versions` lists supported versions. Also confirm the managed add-on pins exist for the target: `aws eks describe-addon-versions --kubernetes-version <minor> --addon-name <name>` for `vpc-cni`, `coredns`, `kube-proxy`, `aws-ebs-csi-driver`, `eks-pod-identity-agent`. Override with `aws.addonVersions` in the stack config if the defaults in `pulumi/src/providers/aws/cluster.ts` do not support the target.

## 3. Upgrade the control plane via config

Edit `iac/pulumi/Pulumi.<stack>.yaml` (gitignored) and change only `k8sVersion` under `kubeclaw:cluster`:

```yaml
config:
  kubeclaw:cluster:
    k8sVersion: "1.38"   # was "1.37"
```

Preview, and read the diff. Expect the cluster and every node pool or node group to show an in-place update, not a replace. If anything shows `replace` on the cluster, stop (see [resize.md](resize.md) for the recreate path).

```sh
cd iac/pulumi
pulumi preview --stack <stack> --diff
pulumi up --stack <stack>
```

`pulumi up` upgrades the control plane first, then rolls the node pools. Do not run it with `--yes` until you have read the preview.

How the node roll behaves (from the code):

- GKE: node pools use `strategy: SURGE, maxSurge: 1, maxUnavailable: 0`, so one extra node is created, then one old node is drained and removed at a time (`pulumi/src/providers/gcp/nodepools.ts`). The pool `version` follows `k8sVersion`.
- AKS: node pools use the AKS default surge upgrade (one extra node, then drain and replace) driven by the pool `orchestratorVersion`, which follows `k8sVersion`. AKS upgrades the control plane before the pools. Verified live: pending.
- EKS: managed node groups use `updateConfig.maxUnavailable: 1` (`pulumi/src/providers/aws/nodegroups.ts`). One node is replaced at a time. The Cluster Autoscaler is a Helm release in `kube-system`; check that its chart still matches the new minor (`kubectl -n kube-system get deploy` and the chart pin in `pulumi/src/providers/aws/autoscaler.ts`). Autoscaler minor should match the cluster minor.

If an upgrade stalls, do not cancel blindly. Check `pulumi stack --stack <stack>` and the cloud console for the operation first. `pulumi cancel --stack <stack>` only releases the Pulumi lock; it does not stop the cloud operation.

## 4. New nodes are prepped automatically

The node-prep DaemonSet `kubeclaw-node-prep` (namespace `kubeclaw-iac-system`) runs on every node, including the new ones created during the roll. It sets `net.ipv4.conf.all.proxy_arp=1`, annotates the node `kubeclaw.ai/proxy-arp=1`, and removes the transient taint `startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep`. New nodes are tainted `NoSchedule` until that happens, so no workload lands on an unprepped node. You do not need to do anything, but watch it:

```sh
kubectl -n kubeclaw-iac-system rollout status ds/kubeclaw-node-prep
kubectl get nodes -o custom-columns=NAME:.metadata.name,VERSION:.status.nodeInfo.kubeletVersion,PROXY_ARP:.metadata.annotations.kubeclaw\\.ai/proxy-arp
```

On AKS there is no startup taint at all (the provider cannot send node initialization taints), so new nodes can take pods before node-prep finishes. Watch the same `proxy-arp` annotation on each new node during the roll. On GKE, whether the built-in autoscaler honors the `startup-taint.cluster-autoscaler.kubernetes.io/` prefix is unconfirmed until the live run (see `iac/README.md`).

## Verify

`kubeclaw doctor` does not check a bare cluster, so the documented equivalent is the IaC-side verify:

```sh
cd iac
scripts/handoff.sh <stack>
```

All checks must print `PASS` and the script must end with `verify: all checks passed` (server version, `certificates.k8s.io` APIs, proxy-arp on every node, no leftover startup taint, one default StorageClass, NetworkPolicy enforcement, object-store Secret and ConfigMap). Then, if KubeClaw is installed:

```sh
KUBECONFIG=~/.kubeclaw/clusters/<stack>.kubeconfig kubeclaw doctor --deployed --context <context>
```

`doctor --deployed` needs a deployed workload and a `-f` config file (default `kubeclaw.yaml`), so it applies only once KubeClaw is installed.

## Rollback

Kubernetes control planes cannot be downgraded. If the new minor breaks something, the path is a new stack on the old minor (see [disaster-recovery.md](disaster-recovery.md)). Node pools can be rolled back only to a version the control plane still supports. Test upgrades on a `small` stack first.
