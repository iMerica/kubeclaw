# Runbook: resize (change size profile)

Moves a stack between `small`, `medium` and `large`, or tunes node counts inside one size.

> **Verified live: pending (3.6/4.6).** Written offline. Whether each step recreates the cluster is derived from the code and the cloud's documented behavior, not observed.

## Read this first: small to medium recreates the cluster

> **WARNING: `small` is zonal and `medium` and `large` are regional (three zones).**
> Changing `size` from `small` to `medium` or `large` changes the cluster location. On GKE a zonal cluster cannot become regional in place, so Pulumi **replaces the cluster**: every workload, PVC and in-cluster object on it is destroyed. On EKS the zone count changes from 1 to 3 (`zones` must list exactly 1 zone for `small`, 3 otherwise), which changes subnets and node group placement. Treat it as a recreate there too. On AKS the zone list on the pools changes from 1 to 3 zones, which AKS does not allow in place, so treat it as a recreate as well (verified live: pending).
> **Do not run `pulumi up` on an existing `small` stack after editing `size`.** Use the migration path below.

| Change | Topology change | Cluster recreated? | Path |
|---|---|---|---|
| `small` to `medium` or `large` | zonal to regional | **Yes** (treat as yes on both clouds) | Migration path (new stack) |
| `medium` or `large` to `small` | regional to zonal | **Yes** | Migration path (new stack) |
| `medium` to `large` or `large` to `medium` | none | No, but node pools are replaced (new machine shapes) | In-place, see below |
| Node counts only, same size | none | No | `poolOverrides`, see below |

Sizes are defined in `iac/pulumi/src/sizes.ts` (provisional until calibrated). Machine types per cloud are in `iac/pulumi/src/providers/*/machines.ts`.

## Option A: same topology (medium to large, or counts only)

1. Run `iac/scripts/handoff.sh <stack>` and confirm it passes.
2. Edit `iac/pulumi/Pulumi.<stack>.yaml` (gitignored). For a node-count change keep `size` and add:

   ```yaml
   config:
     kubeclaw:cluster:
       poolOverrides:
         workers:
           minNodes: 3
           maxNodes: 8
   ```

   Allowed keys per pool (`system` or `workers`): `minNodes`, `maxNodes`, `bootDiskGiB` (at least 50). For medium to large, change `size`. Note the stack name convention is `<cloud>-<size>`; a stack named `gcp-medium` running `large` still works but is confusing, so prefer a new stack (Option B) when you want a clean name and example file.
3. `cd iac/pulumi && pulumi preview --stack <stack> --diff`. Required: the cluster resource shows **no** `replace`. If it does, stop and use Option B.
4. Node pool changes: a new machine type replaces the pool. Expect pool replacement (workloads on the old pool are drained). Run `pulumi up --stack <stack>` in a quiet period. Changing only min and max is an in-place autoscaling update.
5. Remember the cloud quotas (see `iac/README.md`, Prerequisites) cover the new maximum before you apply.

## Option B: migration path (new stack, then cut over)

Use this for any change that recreates the cluster. You build the new cluster next to the old one, move data, then switch.

1. **Create the new stack.** Follow the quickstart in `iac/README.md` for the target size, with a distinct stack name:

   ```sh
   cd iac/pulumi
   pulumi stack init gcp-medium --secrets-provider=passphrase
   cp Pulumi.gcp-medium.yaml.example Pulumi.gcp-medium.yaml
   # edit: replace PLACEHOLDER values, authorizedNetworks, zones
   pulumi preview --stack gcp-medium
   pulumi up --stack gcp-medium        # creates billable resources, see COSTS.md
   ../scripts/handoff.sh gcp-medium
   ```

   The new stack gets its own bucket and credentials (`kubeclaw-<stack>-snapshots` on AWS with an account suffix, `<project>-<stack>-snapshots` on GCS), so the old data is not visible to it.
2. **Install KubeClaw on the new cluster** with the `kubeclaw` CLI, using the kubeconfig and context from `handoff.sh`:

   ```sh
   export KUBECONFIG=~/.kubeclaw/clusters/<new-stack>.kubeconfig
   kubeclaw deploy --context <new-context> --dry-run -f workload.yaml
   ```

   The `kubeclaw` CLI has no `--kubeconfig` flag; it uses `KUBECONFIG` and `--context`.

   Agent Substrate must be installed first and `kubeclaw deploy` has open upstream gaps U1 and U2 (see `iac/README.md`). Do not proceed past a failed dry run.
3. **Move the data.** There is **no `kubeclaw snapshot` or `kubeclaw restore` command** in the current CLI (checked against `kubeclaw --help`), and the object-store client is not exercised live yet (ADR-016.5). So there is no supported KubeClaw-level export. What the IaC can support is copying the old bucket's objects to the new bucket with the cloud tools, using the old and new stack outputs for bucket names:

   - GCP: `gcloud storage rsync --recursive gs://<old-bucket>/kubeclaw/snapshots/ gs://<new-bucket>/kubeclaw/snapshots/` (gcloud not installed on the authoring machine; syntax checked against Google's documentation only).
   - AWS: `aws s3 sync s3://<old-bucket>/kubeclaw/snapshots/ s3://<new-bucket>/kubeclaw/snapshots/`
   - Azure: `azcopy copy 'https://<old-account>.blob.core.windows.net/<old-container>/kubeclaw/snapshots/*' 'https://<new-account>.blob.core.windows.net/<new-container>/kubeclaw/snapshots/' --recursive` (Azure: syntax checked against Microsoft docs only (the `az` CLI is not installed on the authoring machine). Verified live: pending.)

   Run it with an admin identity, not the stack's dedicated object-store key (that key is limited to its own bucket and prefix). Data on cluster volumes (PVCs, workspace state) is not in the bucket; export it with the application's own tooling before cut over, or accept that it starts empty. Test the restore on the new cluster before step 4.
4. **Cut over.** Stop traffic and writes on the old cluster, repeat the bucket sync once for the final delta, start the workload on the new cluster, repoint whatever reaches it.
5. **Keep the old stack for a soak period** (days), then remove it with [destroy.md](destroy.md). Delete the old handoff files in `~/.kubeclaw/clusters/` afterwards.

## Verify

`kubeclaw doctor` does not check a bare cluster, so the documented equivalent is the IaC-side verify, run against the stack you are keeping (the new one for Option B):

```sh
cd iac
scripts/handoff.sh <stack>
```

All checks must pass and the script must end with `verify: all checks passed`. Also confirm the node count and shapes match the target size:

```sh
kubectl --kubeconfig ~/.kubeclaw/clusters/<stack>.kubeconfig get nodes -L kubeclaw.ai/pool,node.kubernetes.io/instance-type
```

If KubeClaw is installed, finish with `KUBECONFIG=~/.kubeclaw/clusters/<stack>.kubeconfig kubeclaw doctor --deployed --context <context>`.
