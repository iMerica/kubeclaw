# Runbook: rotate object-store credentials

Replaces the static key pair KubeClaw uses for the snapshot and state bucket, without a window where no valid key exists.

> **Verified live: pending (3.6/4.6).** Written offline. Two things are unconfirmed until the live runs: that Pulumi replaces the key with the ordering described, and how long KubeClaw takes to pick up a changed Secret (the object-store client is not exercised live yet, ADR-016.5, and the consumer wiring is upstream ask U9).

## What is being rotated

| Cloud | Principal | Key type | Pulumi resource | Name in the stack |
|---|---|---|---|---|
| GCP | Dedicated service account `<stack>-objstore` | GCS HMAC key | `gcp:storage/hmacKey:HmacKey` | `<stack>-objstore-hmac` |
| Azure | Random static S3 key pair held by the S3Proxy gateway (Blob is reached with Workload Identity, no Azure key) | Random string and password | `random:index/randomString:RandomString`, `random:index/randomPassword:RandomPassword` | `<stack>-s3proxy-access-key`, `<stack>-s3proxy-secret-key` |
| AWS | Dedicated IAM user `kubeclaw-<stack>-objstore` | IAM access key | `aws:iam/accessKey:AccessKey` | `<stack>-objstore-key` |

The key pair is published in the cluster as Secret `kubeclaw-objectstore-credentials` in namespace `kubeclaw-iac-system`, with data keys `accessKey` and `secretKey`. The stack outputs hold the same values as Pulumi secrets. Never put key values in shell history, files or tickets. This runbook feeds values through `jq` and `kubectl` without echoing them.

Both clouds allow more than one live key per principal (AWS: up to 2 per IAM user, GCS: several HMAC keys per service account). That is what makes an overlap possible.

## Why the order matters

If you only run `pulumi up --target-replace` on the key, Pulumi creates the new key, updates the Secret, then deletes the old key in the same run. Anything still holding the old key in memory then fails. So rotate in three phases, keeping a standby key valid until every consumer has moved.

## Prerequisites

- `iac/scripts/handoff.sh <stack>` passes (see Verify).
- Admin access to the cloud account (not the object-store key itself) and to the cluster.
- Pulumi login and secrets provider access.
- Know which KubeClaw components read the Secret and how they reload it. Until the upstream wiring lands (U9), assume a restart of the consumer is needed.

```sh
export STACK=<stack>
export KUBECONFIG=~/.kubeclaw/clusters/$STACK.kubeconfig
```

## Azure: one-step rotation

Azure has no cloud-side key to stand up first. The static S3 key pair exists only inside the S3Proxy gateway config and the handoff Secret, and Pulumi writes both. Azure commands in this runbook: syntax checked against Microsoft docs only. Verified live: pending.

```sh
cd iac/pulumi
pulumi stack --show-urns --stack $STACK | grep -E 's3proxy-(access|secret)-key'
pulumi up --stack $STACK --target-replace '<access-key-urn>' --target-replace '<secret-key-urn>'
```

Read the preview. Expect: both random values replaced, the S3Proxy config Secret and `kubeclaw-objectstore-credentials` updated, and the S3Proxy Deployment rolled (its pod template carries a config checksum). Then restart the consumers and verify as in Phase 1 steps 3 and 4. In `authMode: account-key` the storage account key is a second secret: rotate it with `az storage account keys renew -g kubeclaw-$STACK -n <account> --key key1`, then run `pulumi refresh --stack $STACK` and `pulumi up --stack $STACK`. If you suspect the keys leaked, run the rotation at once. Skip Phases 1 to 3 below, which describe GCP and AWS.

## Phase 1: add a standby key, move consumers to it

1. Create a second key for the same principal, directly in the cloud, and capture it in a protected variable or a mode 0600 file that you delete afterwards.

   GCP (gcloud not installed on the authoring machine; syntax checked against Google's documentation only):

   ```sh
   gcloud storage hmac create <stack>-objstore@<project>.iam.gserviceaccount.com --format=json
   ```

   AWS:

   ```sh
   aws iam create-access-key --user-name kubeclaw-$STACK-objstore
   ```

   The GCP service account id is the first 20 characters of the stack name plus `-objstore`. Confirm the exact email in the console or with `pulumi stack --show-urns --stack $STACK`.
2. Write the standby key into the Secret. Build the patch from variables that hold the two values (`NEW_ACCESS`, `NEW_SECRET`), not literals on the command line:

   ```sh
   kubectl -n kubeclaw-iac-system create secret generic kubeclaw-objectstore-credentials \
     --from-literal=accessKey="$NEW_ACCESS" --from-literal=secretKey="$NEW_SECRET" \
     --dry-run=client -o yaml | kubectl apply -f -
   unset NEW_ACCESS NEW_SECRET
   ```

3. Restart the consumers so they read the standby key (names depend on how KubeClaw is installed; list them with `kubectl get pods -A` and restart the owning workload with `kubectl rollout restart <kind>/<name> -n <ns>`).
4. Verify the consumers work on the standby key (see Verify, and check their logs for object-store errors).

## Phase 2: rotate the Pulumi-managed key

1. Find the URN:

   ```sh
   cd iac/pulumi
   pulumi stack --show-urns --stack $STACK | grep -E 'HmacKey|AccessKey'
   ```

2. Preview, then replace only that key:

   ```sh
   pulumi up --stack $STACK --target-replace '<urn-from-above>'
   ```

   Read the preview first. Expect: new key created, Secret `kubeclaw-objectstore-credentials` updated (this overwrites the standby values you applied by hand), old key deleted, no other resource touched. The consumers are still running on the standby key from Phase 1, so nothing breaks.
3. Restart the consumers again so they move to the new Pulumi-managed key, and verify.

## Phase 3: remove the standby key

Only after Phase 2 verifies, delete the standby from the cloud.

GCS HMAC keys must be deactivated before deletion (gcloud, syntax unverified locally):

```sh
gcloud storage hmac update <standby-access-id> --deactivate
gcloud storage hmac delete <standby-access-id>
```

AWS:

```sh
aws iam list-access-keys --user-name kubeclaw-$STACK-objstore
aws iam update-access-key --user-name kubeclaw-$STACK-objstore --access-key-id <standby-id> --status Inactive
# wait, confirm nothing breaks, then
aws iam delete-access-key --user-name kubeclaw-$STACK-objstore --access-key-id <standby-id>
```

Setting the key inactive first gives you an undo step. `list-access-keys` should end with exactly one active key, the Pulumi-managed one.

## If something goes wrong

- Consumers fail after Phase 1: re-apply the previous Secret (`pulumi stack output --json --show-secrets` holds the Pulumi-managed pair, which is still valid), restart, then delete the failed standby key.
- Failure after Phase 2: the standby is still valid. Re-apply it to the Secret, restart consumers, investigate, then repeat Phase 2.
- Suspected key leak: skip the gentle path. Deactivate the leaked key in the cloud first, then run Phase 2 and restart consumers. Expect a short interruption of snapshot reads and writes.
- Pulumi state drift after a mistake: `pulumi refresh --stack $STACK` then `pulumi preview --stack $STACK --diff`.

## Other secrets

- Pulumi secrets provider or passphrase: `pulumi stack change-secrets-provider --stack $STACK` (re-encrypts the stack). Keep the old passphrase until you confirm the stack opens with the new one. Passphrase stays an env var (`PULUMI_CONFIG_PASSPHRASE`), never a file.
- Cluster admin access is cloud IAM (GCP project IAM, `aws.adminPrincipalArn` on EKS, or the Entra ID groups in `azure.adminGroupObjectIds` on AKS). Rotate those in the cloud's IAM, not here. The generated kubeconfig has no long-lived token.

## Verify

`kubeclaw doctor` does not check a bare cluster, so the documented equivalent is the IaC-side verify:

```sh
cd iac
scripts/handoff.sh $STACK
```

It must end with `verify: all checks passed`; check 5 confirms the Secret and CA ConfigMap exist (it does not read values or call the bucket). Then confirm the Secret changed without printing it:

```sh
kubectl -n kubeclaw-iac-system get secret kubeclaw-objectstore-credentials -o jsonpath='{.metadata.resourceVersion}{"\n"}'
```

The version must differ from before each phase. Finally, if KubeClaw is installed, run `kubeclaw doctor --deployed --context <context>` and confirm snapshot reads and writes in the consumer logs.
