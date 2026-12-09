# Runbook: destroy a stack

Safe teardown order: remove KubeClaw, then the cluster, then check for orphans.

> **Verified live: pending (GCP, AWS and Azure).** Azure commands: syntax checked against Microsoft docs only (the `az` CLI is not installed on the authoring machine). Verified live: pending.
>
> Original note: Written offline. Orphan behavior (disks, load balancers, NAT) depends on what workloads created at run time and is unverified.

## Order, and why

1. `kubeclaw uninstall` (removes what the CLI created: workloads, Agent Substrate, volumes it owns).
2. Decide what happens to the snapshot bucket (retention choices below).
3. Turn off deletion protection (medium and large).
4. `pulumi destroy`.
5. Orphan checks in the cloud.
6. Clean up local files and the stack record.

If you destroy the cluster first, cloud resources that Kubernetes created for workloads (persistent disks, load balancers) have no controller left to delete them. They stay billed and block deleting the VPC or subnets.

## 1. Uninstall KubeClaw

The `kubeclaw` CLI selects the cluster from your current kubeconfig context. It has no `--kubeconfig` flag, so point `KUBECONFIG` at the handoff file:

```sh
export KUBECONFIG=~/.kubeclaw/clusters/<stack>.kubeconfig
kubectl config current-context
kubeclaw uninstall --dry-run
kubeclaw uninstall
```

By default `uninstall` preserves durable workspace and state data. Deleting that data needs both flags and is irreversible:

```sh
kubeclaw uninstall --delete-data --confirm-delete-data DELETE-DURABLE-DATA
```

Use the destructive form only when you have decided the data is not needed. Then confirm nothing is left that holds cloud resources:

```sh
kubectl get pvc -A
kubectl get svc -A --field-selector spec.type=LoadBalancer
kubectl get ingress,gateways.gateway.networking.k8s.io -A
```

Delete any leftover PVCs and LoadBalancer Services you own so the cloud controllers release the disks and load balancers while the cluster is still alive. The IaC's own namespace `kubeclaw-iac-system` (node-prep DaemonSet, object-store Secret) is removed by `pulumi destroy`.

## 2. Bucket retention: choose one

Each stack has a private, versioned snapshot bucket. `forceDestroy` is on for `small` only. For `medium` and `large`, `pulumi destroy` fails on a non-empty bucket.

| Choice | When | How |
|---|---|---|
| **Delete everything** | Throwaway stack, or data already exported | `small`: nothing to do. `medium` and `large`: empty it first (below). |
| **Export, then delete** | You may need the snapshots later | Copy to another bucket you own, then empty and destroy. |
| **Keep the bucket** | Retain data after the cluster is gone | Remove the bucket resources from Pulumi state so destroy skips them (below). |

Export (gcloud not installed on the authoring machine; syntax checked against Google's documentation only):

```sh
gcloud storage rsync --recursive gs://<bucket>/ gs://<archive-bucket>/<stack>/
aws s3 sync s3://<bucket>/ s3://<archive-bucket>/<stack>/
```

Azure (Blob container behind the S3Proxy gateway; `azcopy` syntax per Microsoft docs, unverified):

```sh
azcopy copy 'https://<account>.blob.core.windows.net/<container>/*' 'https://<archive-account>.blob.core.windows.net/<archive-container>/<stack>/' --recursive
```

Empty a versioned bucket (all versions, not only current objects):

```sh
gcloud storage rm --recursive gs://<bucket>/**          # GCS: also remove noncurrent versions, add --all-versions
aws s3 rm s3://<bucket> --recursive                     # current versions only
az storage blob delete-batch --account-name <account> -s <container> --auth-mode login   # Azure: current versions only; versions need `az storage blob list --include v` then delete by version id
aws s3api list-object-versions --bucket <bucket>        # then delete remaining versions and delete markers
```

On AWS, `aws s3 rm` does not remove noncurrent versions or delete markers. For a versioned bucket, delete versions listed by `aws s3api list-object-versions` with `aws s3api delete-objects`, or set `forceDestroy` for the stack's bucket instead (a code change in `pulumi/src/providers/aws/objectstore.ts`; the supported knob is `forceDestroy` in the provider module, not stack config).

Keep the bucket: find the URNs with `pulumi stack --show-urns --stack <stack>`, then for each bucket-related URN (the bucket and its dependents such as versioning, lifecycle, policy):

```sh
pulumi state delete '<bucket-urn>' --target-dependents --force --stack <stack>
```

Preview what state delete will drop before confirming. The bucket stays in the cloud, unmanaged, still billed for storage, and its IAM user or service account and key are removed by destroy (so nothing can write to it afterwards). Record its name somewhere durable.

Bucket retention defaults: noncurrent versions expire after 30 days; live objects never expire unless `retentionDays` was set in code.

## 3. Deletion protection

`medium` and `large` clusters have deletion protection on by default (GKE `deletionProtection`, EKS `deletionProtection`, Azure `deletionProtection`, which is a `CanNotDelete` lock on the resource group); `small` does not. Turn it off with a normal apply first, or `pulumi destroy` fails at the cluster:

```yaml
# iac/pulumi/Pulumi.<stack>.yaml
config:
  kubeclaw:cluster:
    gcp:                          # or aws: or azure:
      deletionProtection: false
```

```sh
cd iac/pulumi
pulumi up --stack <stack>         # read the preview: only the protection flag should change
```

## 4. Destroy

```sh
cd iac/pulumi
pulumi destroy --stack <stack> --preview-only
pulumi destroy --stack <stack>
```

`pulumi destroy` is irreversible. Read the preview. If it stops partway (for example a VPC that still has network interfaces), fix the cause, then rerun `pulumi destroy`. Do not use `pulumi stack rm --force` to get past an error: it forgets resources and leaves them running and billed.

To also remove the stack record and its config file after a successful destroy: `pulumi stack rm <stack> --yes`. Keep the stack and its backups until the orphan checks below pass.

## 5. Orphan checks

Run these with admin credentials. Each list must be empty (or contain only things you meant to keep). Replace `<stack>` with the stack name; resources carry the stack name and the tags from `kubeclaw:cluster.tags`.

### GCP

(gcloud not installed on the authoring machine; syntax checked against Google's documentation only.)

```sh
gcloud container clusters list --project <project>
gcloud compute disks list --project <project> --filter="name~<stack> OR name~pvc"
gcloud compute forwarding-rules list --project <project>
gcloud compute addresses list --project <project>
gcloud compute routers list --project <project>
gcloud compute networks list --project <project>
gcloud storage buckets list --project <project> --filter="name~<stack>"
gcloud iam service-accounts list --project <project> --filter="email~<stack>"
gcloud storage hmac list --project <project>
```

Look for: leftover disks from PVCs, forwarding rules and static addresses from load balancers, Cloud NAT and router, the VPC, the snapshot bucket (if you chose to keep it, that is expected), the node and object-store service accounts, and any HMAC key left active.

### Azure

(`az` not installed on the authoring machine; syntax checked against Microsoft documentation only. Verified live: pending.)

```sh
az group list --query "[?starts_with(name,'kubeclaw-<stack>') || starts_with(name,'MC_')].name" -o tsv
az aks list -o table
az resource list -g kubeclaw-<stack> -o table
az lock list -g kubeclaw-<stack> -o table
az network public-ip list -o table
az network nat gateway list -o table
az disk list --query "[?contains(name,'pvc')].{name:name,rg:resourceGroup,state:diskState}" -o table
az storage account list -g kubeclaw-<stack> -o table
az identity list -g kubeclaw-<stack> -o table
```

Look for: the resource group and the AKS-managed node resource group (`MC_...`), leftover managed disks from PVCs, public IPs and the NAT gateway (silent cost), the storage account (expected only if you kept it), and any `CanNotDelete` lock that blocks deletion (remove with `az lock delete --ids <lock-id>` after you are sure). The commands must return nothing for the stack's resource group, or `az group show -n kubeclaw-<stack>` must report `ResourceGroupNotFound`.

### AWS

```sh
aws eks list-clusters --region <region>
aws ec2 describe-volumes --region <region> --filters Name=status,Values=available
aws ec2 describe-nat-gateways --region <region> --filter Name=state,Values=available
aws ec2 describe-addresses --region <region>
aws ec2 describe-network-interfaces --region <region> --filters Name=status,Values=available
aws elbv2 describe-load-balancers --region <region>
aws elb describe-load-balancers --region <region>
aws autoscaling describe-auto-scaling-groups --region <region>
aws ec2 describe-vpcs --region <region> --filters Name=tag:Name,Values='*<stack>*'
aws s3api list-buckets
aws iam list-access-keys --user-name kubeclaw-<stack>-objstore
```

Look for: unattached (`available`) EBS volumes from PVCs, NAT gateways and Elastic IPs (the largest silent cost), load balancers, leftover network interfaces blocking VPC deletion, ASGs, the VPC, and the bucket. The last command should fail with `NoSuchEntity` after destroy (the IAM user is gone).

## 6. Local cleanup

```sh
rm -f ~/.kubeclaw/clusters/<stack>.kubeconfig ~/.kubeclaw/clusters/<stack>.yaml
unset KUBECONFIG
```

Remove `iac/pulumi/Pulumi.<stack>.yaml` if you will not recreate the stack. Remove any exported state file (`pulumi-stack-export` copies) that you created.

## Verify

`kubeclaw doctor` does not check a bare cluster, and after a destroy there is no cluster to check. The equivalent here is proof that nothing remains: `pulumi stack --stack <stack>` shows no resources (if you kept the record), `kubectl --kubeconfig <file> get nodes` fails to connect, and every orphan check in section 5 returns empty. To confirm the opposite case, that you did not destroy the wrong stack, run `iac/scripts/handoff.sh <other-stack>` against each stack you meant to keep and expect `verify: all checks passed`.
