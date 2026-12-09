# Runbook: disaster recovery

What lives where, what you can rebuild, and how to rebuild a cluster from the bucket.

> **Verified live: pending (3.6/4.6).** Written offline. Read the limits section first: there is no KubeClaw restore command today, and the object-store client has not been exercised against a real bucket (ADR-016.5).

## What lives where

| Thing | Lives in | Survives cluster loss? | Rebuilt by |
|---|---|---|---|
| Cloud network, cluster, node pools, IAM | Cloud account, described by the Pulumi stack | n/a | `pulumi up` |
| Pulumi state, including secrets (object-store keys) | Pulumi backend (`file://`, `gs://`, `s3://` or Pulumi Cloud) | Yes | Backups of the backend |
| Pulumi secrets provider key or passphrase | Your password manager, or KMS (`gcpkms://`, `awskms://`, `azurekeyvault://`) | Yes | Cannot be rebuilt. Lose it and the state cannot be decrypted |
| Stack config file `iac/pulumi/Pulumi.<stack>.yaml` | Local disk only (gitignored) | Yes, if you back it up | Re-create from `Pulumi.<cloud>-<size>.yaml.example` |
| Snapshot and state bucket (`kubeclaw/snapshots/` prefix, versioned) | Cloud object store | Yes | Versioning, 30 day noncurrent retention |
| Object-store key pair | Pulumi state, and Secret `kubeclaw-objectstore-credentials` in `kubeclaw-iac-system` | State copy: yes | Re-issued by `pulumi up` (see [rotate-credentials.md](rotate-credentials.md)) |
| Node-prep DaemonSet, default StorageClass, namespaces | Cluster, described by the stack | No | `pulumi up` |
| KubeClaw, Agent Substrate, workloads, policies | Cluster, installed by the `kubeclaw` CLI | No | `kubeclaw deploy` from your `kubeclaw.yaml` and `workload.yaml` |
| PVC data (workspace, session state not in the bucket) | Cloud disks | Only if the disks outlive the cluster | Not rebuilt by the IaC |
| Kubeconfig and handoff file | `~/.kubeclaw/clusters/` | Yes | `iac/scripts/handoff.sh <stack>` |

Back up, outside the cluster and outside the repo: the Pulumi backend, the passphrase or KMS key access, `Pulumi.<stack>.yaml`, and your `kubeclaw.yaml` and `workload.yaml`. Export state before risky changes: `pulumi stack export --file <file> --stack <stack>` (add `--show-secrets` only if the file stays in an encrypted store).

## Limits you must know

- **No KubeClaw restore command.** `kubeclaw --help` offers `deploy`, `upgrade`, `uninstall` and others, but no snapshot or restore. This runbook can rebuild the cluster and re-attach the bucket. It cannot make KubeClaw re-import snapshots; that depends on upstream work.
- **ADR-016.5.** The object-store client is not wired into the live CLI. What KubeClaw writes to the bucket, and whether it can read it back, is unproven. Treat the bucket as a possible backup, not a verified one.
- **Upstream gaps U1 and U2** (see `iac/README.md`) can stop a green `kubeclaw deploy` on a cloud cluster today.
- Disks left by workloads are cloud resources outside the stack. The IaC does not know about them.

## Scenario A: cluster is broken, stack state is intact

1. `cd iac/pulumi && pulumi refresh --stack <stack> --preview-only`. Read what the cloud no longer has.
2. If the cluster is gone or unrecoverable: `pulumi refresh --stack <stack>` to adopt reality, then `pulumi up --stack <stack>` to recreate it. The bucket and keys are separate resources and are kept if they still exist. Deletion protection on `medium` and `large` stops accidental loss of the cluster itself.
3. `iac/scripts/handoff.sh <stack>` (see Verify).
4. Reinstall KubeClaw (below).

## Scenario B: whole region or project lost, state intact

1. Edit `Pulumi.<stack>.yaml` or start a new stack in another region (`region`, `zones`, and for GCP `gcp.project`, for Azure `azure.subscriptionId`).
2. New stack: follow the quickstart in `iac/README.md`. The bucket name includes the stack (and, on AWS, the account id), so it does not collide.
3. If the old bucket survives and is reachable, copy it in (Rebuild from bucket).
4. Reinstall KubeClaw.

## Scenario C: Pulumi state lost, cloud resources still exist

Without state, Pulumi will try to create everything again and collide on names. Do not run `pulumi up` blindly.

1. Restore the state backup if you have one: `pulumi stack import --file <file> --stack <stack>` into an initialized stack with the same secrets provider and passphrase.
2. If there is no backup, the supported path is a new stack, then copy data across (Rebuild from bucket) and remove the unmanaged old resources by hand using the orphan checks in [destroy.md](destroy.md). Adopting each resource with `pulumi import` is possible but slow and error-prone; it is not covered here.

## Scenario D: bucket lost or emptied

Versioning keeps noncurrent versions for 30 days. Recover deleted objects before then by restoring prior versions in the cloud console or CLI (`aws s3api list-object-versions`, or for GCS `gcloud storage ls --all-versions`, or for Azure `az storage blob list --account-name <account> -c <container> --include v --auth-mode login`; GCP and Azure syntax unverified locally). After 30 days they are gone. If the bucket itself is deleted, `pulumi up` recreates it empty.

## Rebuild from bucket

Use this when a new cluster must pick up data from the old stack's bucket.

1. Provision the new cluster and verify it (Scenario A or B, or the quickstart).
2. Find both buckets: the old name from the old stack or the cloud console, the new name from the new stack's handoff file (`objectStore.bucket` in `~/.kubeclaw/clusters/<new-stack>.yaml`, which holds no secret values).
3. Copy the objects with admin credentials (not the stack's object-store key):

   ```sh
   aws s3 sync s3://<old-bucket>/kubeclaw/snapshots/ s3://<new-bucket>/kubeclaw/snapshots/
   gcloud storage rsync --recursive gs://<old-bucket>/kubeclaw/snapshots/ gs://<new-bucket>/kubeclaw/snapshots/
   azcopy copy 'https://<old-account>.blob.core.windows.net/<old-container>/kubeclaw/snapshots/*' 'https://<new-account>.blob.core.windows.net/<new-container>/kubeclaw/snapshots/' --recursive
   ```

   (Use the line for your cloud. gcloud is not installed on the authoring machine; syntax checked against Google's documentation only. Azure: syntax checked against Microsoft docs only (the `az` CLI is not installed on the authoring machine). Verified live: pending.) Cross-cloud copies work through the local machine or a transfer service, but object names and prefixes must stay identical.
4. Reinstall KubeClaw on the new cluster with the same `kubeclaw.yaml` and `workload.yaml`:

   ```sh
   export KUBECONFIG=~/.kubeclaw/clusters/<new-stack>.kubeconfig
   kubeclaw deploy --context <new-context> --dry-run -f workload.yaml
   kubeclaw deploy --context <new-context> -f workload.yaml
   ```

   Agent Substrate must be installed first and is not done by the IaC.
5. Whether the workload then uses the copied snapshots is up to KubeClaw's own behavior and is unverified (ADR-016.5). Check its logs and `kubeclaw status --deployed --context <new-context> -f workload.yaml`.

## Verify

`kubeclaw doctor` does not check a bare cluster, so the documented equivalent is the IaC-side verify:

```sh
cd iac
scripts/handoff.sh <stack>
```

It must end with `verify: all checks passed`. When KubeClaw is installed, finish with:

```sh
KUBECONFIG=~/.kubeclaw/clusters/<stack>.kubeconfig kubeclaw doctor --deployed --context <context> -f workload.yaml
```

Also confirm the bucket copy completed by comparing object counts and sizes in the cloud console or CLI for both buckets.
