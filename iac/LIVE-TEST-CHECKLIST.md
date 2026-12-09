# Live test checklist

Everything in this IaC passes its offline checks (unit tests, policy pack, offline `pulumi preview`). None of it has run against a real cloud. This file lists every item that is still unproven, one section per cloud, with the command or check that proves it. Run these yourself: nothing here is run by CI or by an agent.

Rules for every run:

- Read [COSTS.md](COSTS.md) first. `pulumi up` creates billable resources. A `small` stack costs a few dollars for a two-hour test. Set a time box and always destroy afterwards.
- Stack names: `gcp-small`, `aws-small`, `azure-small`. Example config files are `iac/pulumi/Pulumi.<stack>.yaml.example`.
- Do `pulumi up`, then `iac/scripts/handoff.sh <stack>`, then `iac/scripts/verify-live.sh <stack>` (it also needs the `kubeclaw` and `ate` CLIs, plus `ACTOR` and `ATESPACE`). Evidence lands in `iac/evidence/<stack>/<date>/`. Check it holds no secrets before sharing it.
- Two upstream gaps stop a green `kubeclaw deploy` on any cloud today (U1: the `proxy_arp` check only works on kind; U2: nothing installs Agent Substrate). So the partial live test is: provision, run `handoff.sh` (its IaC-side checks), run the items below, destroy. Skip `kubeclaw deploy` until those land.
- Mark each item as PASS, FAIL or SKIP with the date. Record the exact error text for any FAIL.

Shell variables used below: `STACK` (stack name), `KUBECONFIG=~/.kubeclaw/clusters/$STACK.kubeconfig` (written by `handoff.sh`).

---

## Cross-cloud items

These apply to all three clouds, so they are listed once.

### X1. NetworkPolicy negative probe (all clouds)

What: the CNI must actually block traffic. kind cannot prove this (its CNI does not enforce policy), so only a cloud run can.
Run: `iac/scripts/handoff.sh $STACK` and read check 4. It must print `PASS  NetworkPolicy enforced (negative egress probe)`.
Fail means: a pod under a default-deny egress policy still reached the API server address. Check the CNI settings (GKE Dataplane V2, EKS VPC CNI network policy, AKS Cilium).
By hand: create a namespace, apply a default-deny egress policy, run `kubectl run probe --image busybox:1.37.0 --rm -i --restart=Never -- nc -z -w 5 <kubernetes service cluster IP> 443`. It must fail.

### X2. Wait for node-prep on a fresh node (all clouds)

What: each node must get the annotation `kubeclaw.ai/proxy-arp=1` after the node-prep DaemonSet runs.
Run: `kubectl get nodes -o custom-columns=NAME:.metadata.name,PROXY_ARP:.metadata.annotations.kubeclaw\\.ai/proxy-arp`. Every node must show `1`.
Then scale a worker pool up by one node and repeat. The new node must also reach `1`.

### X3. Object-store credentials and CA published

Run: `kubectl -n kubeclaw-iac-system get secret kubeclaw-objectstore-credentials -o name` and `kubectl -n kubeclaw-iac-system get configmap kubeclaw-objectstore-ca -o name`. Both must exist (`handoff.sh` check 5 does this without reading values).

### X4. Handoff and storage

Run: `handoff.sh $STACK` must end with `verify: all checks passed`. That covers server version 1.37 or newer, the two certificate APIs, annotations, exactly one default StorageClass, the probe and the Secret and ConfigMap.

---

## GCP (GKE Standard), stack `gcp-small`

Prerequisites: `gcloud auth application-default login`, `gke-gcloud-auth-plugin` installed, C3 CPU quota in the region, your public IP as a `/32` in `authorizedNetworks`.

### G1. GKE already has a `standard-rwo` class: does the IaC adopt it cleanly?

Why it matters: GKE creates the `standard-rwo` StorageClass itself. The IaC applies a class with the same name. This only works if server-side apply takes over the existing object. If it does not, `pulumi up` fails with "already exists" or the class ends up with two owners.
Check after `pulumi up`:
```sh
kubectl get sc
kubectl get sc standard-rwo -o yaml | grep -E 'is-default-class|provisioner|managed-by'
```
Pass: `pulumi up` finished with no StorageClass error; exactly one class is `(default)`; `standard-rwo` has label `app.kubernetes.io/managed-by: kubeclaw-iac` and provisioner `pd.csi.storage.gke.io`; the old `standard` class is no longer default.
Then run `pulumi up` a second time. It must show no changes.

### G2. Does the GKE autoscaler honor the startup taint?

Why it matters: new nodes carry the taint `startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep=pending:NoSchedule` until node-prep removes it. Upstream Cluster Autoscaler ignores taints with that prefix when it decides whether a new node would fit a waiting pod. Google's docs do not say whether GKE's built-in autoscaler does the same. If it does not, a pool at 0 nodes will never scale up.
Check (needs a pool that can scale from zero, so use a `large` stack with `workerSpot: true`, or edit the workers pool to `minNodes: 0` on a throwaway stack):
```sh
kubectl create deployment scale-probe --image=registry.k8s.io/pause:3.10 --replicas=1 \
  --overrides='{"spec":{"template":{"spec":{"nodeSelector":{"kubeclaw.ai/pool":"workers"}}}}}'
kubectl get pods -l app=scale-probe -w          # should leave Pending within a few minutes
kubectl get nodes -L kubeclaw.ai/pool
kubectl delete deployment scale-probe
```
Pass: a worker node appears and the pod runs. Fail: pod stays Pending and `kubectl describe pod` says the autoscaler found no node group that fits (a taint mismatch).
Also check the taint is gone after node-prep runs: `kubectl get nodes -o json | jq '[.items[] | select(any(.spec.taints[]?; .key|startswith("startup-taint")))] | length'` must print `0`.
Also check that GKE does not put the taint back on a node where node-prep removed it (watch for a few minutes).

### G3. Google root CAs and the GCS object store

Why it matters: `gcp.caBundlePem` defaults to the Google Trust Services roots. The store uses HMAC keys with SigV4 against `https://storage.googleapis.com`. Nothing has called it yet.
Check from inside the cluster, using the published Secret and CA (do not print the keys):
```sh
kubectl -n kubeclaw-iac-system get configmap kubeclaw-objectstore-ca -o jsonpath='{.data.ca\.crt}' > /tmp/ca.crt
openssl s_client -connect storage.googleapis.com:443 -CAfile /tmp/ca.crt </dev/null 2>&1 | grep 'Verify return code'
```
Pass: `Verify return code: 0 (ok)`.
Then do one signed list and one multipart upload with an S3 client (for example `aws s3api list-objects-v2 --endpoint-url https://storage.googleapis.com --bucket <bucket>` with the HMAC pair as the access and secret key, and a region of `auto`). Record which SigV4 region string works.

### G4. COS nodes and gVisor, regional 1.37 rollout

Check: `kubectl get nodes -o wide` shows `Container-Optimized OS` and version 1.37 on every node. For regional (`medium`, `large`) confirm 1.37 is offered: `gcloud container get-server-config --region <region> --format="yaml(channels)"`.
gVisor itself is proven only by the Agent Substrate install (blocked on U2).

### G5. Destroy leaves nothing

After `pulumi destroy --stack gcp-small` run the GCP orphan checks in [runbooks/destroy.md](runbooks/destroy.md) (clusters, disks, forwarding rules, addresses, routers, networks, buckets, service accounts, HMAC keys). All must be empty.

---

## AWS (EKS), stack `aws-small`

Prerequisites: AWS credentials for the target account, `aws` CLI, quota for `m7i` On-Demand vCPUs, `adminPrincipalArn` is your own identity, your public IP as a `/32` in `endpointAccessCidrs`.

### A1. Two add-on versions were never verified for Kubernetes 1.37

Why it matters: `aws-ebs-csi-driver` and `eks-pod-identity-agent` have pinned versions that were not checked against AWS (the AWS API was not reachable when they were written). A wrong pin makes `pulumi up` fail.
Check BEFORE `pulumi up`:
```sh
aws eks describe-addon-versions --kubernetes-version 1.37 --addon-name aws-ebs-csi-driver \
  --query 'addons[].addonVersions[].addonVersion' --output text
aws eks describe-addon-versions --kubernetes-version 1.37 --addon-name eks-pod-identity-agent \
  --query 'addons[].addonVersions[].addonVersion' --output text
```
Compare with `DEFAULT_ADDON_VERSIONS` in `iac/pulumi/src/providers/aws/cluster.ts`. If a pin is missing from the list, set `aws.addonVersions` in your stack file. Also confirm the three verified pins (`vpc-cni`, `coredns`, `kube-proxy`) still exist.
After `pulumi up`: `aws eks list-addons --cluster-name $STACK` and `kubectl -n kube-system get pods` all Ready.

### A2. `m7i` instance availability

Check: `aws ec2 describe-instance-type-offerings --location-type availability-zone --filters Name=instance-type,Values=m7i.xlarge,m7i.2xlarge,m7i.4xlarge --region <region> --query 'InstanceTypeOfferings[].Location'`. Every zone you list in `zones` must appear. Spot uses one type, so also check `m7i.4xlarge` there.

### A3. Does S3 accept the `s3:prefix` condition on `ListBucketMultipartUploads`?

Why it matters: the object-store IAM policy limits listing to a prefix with `s3:prefix`. AWS may not honor that condition key for listing multipart uploads, which would deny the call KubeClaw makes and break large uploads.
Check with the stack's own key (do not print it). Export the pair from the Secret into `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` in a subshell, then:
```sh
aws s3api list-multipart-uploads --bucket <bucket> --prefix kubeclaw/snapshots/
aws s3api create-multipart-upload --bucket <bucket> --key kubeclaw/snapshots/probe
aws s3api list-multipart-uploads --bucket <bucket> --prefix kubeclaw/snapshots/
aws s3api abort-multipart-upload --bucket <bucket> --key kubeclaw/snapshots/probe --upload-id <id>
```
Pass: no `AccessDenied`. Fail: note which call was denied, then check the policy in `iac/pulumi/src/providers/aws/objectstore.ts` and remove the `s3:prefix` condition from the multipart statement.

### A4. Cluster Autoscaler behavior and the startup taint

Why it matters: the Cluster Autoscaler is installed, but only the chart and its permissions were tested offline. Its scale-up with the startup taint is unproven.
Check:
```sh
kubectl -n kube-system get deploy -l app.kubernetes.io/name=aws-cluster-autoscaler
kubectl -n kube-system logs deploy/<autoscaler-deployment> | tail -50
```
Logs must show it discovered the stack's node groups and no `AccessDenied` errors. Then run the scale probe from G2 (change nothing else) and confirm a worker node is added and the taint is removed by node-prep. Delete the probe deployment when done and confirm the node scales back after the autoscaler's idle period.

### A5. VPC CNI NetworkPolicy and Pod Identity

Run X1. Then check the autoscaler and EBS CSI pods use Pod Identity, not node roles: `aws eks list-pod-identity-associations --cluster-name $STACK`.

### A6. Amazon root CAs

Run the check from G3 with host `s3.<region>.amazonaws.com`. Pass: `Verify return code: 0 (ok)`.

### A7. Destroy leaves nothing

After `pulumi destroy --stack aws-small` run the AWS orphan checks in [runbooks/destroy.md](runbooks/destroy.md). Pay most attention to NAT gateways and Elastic IPs (silent cost) and unattached EBS volumes. For `medium` and `large`, empty the bucket first.

---

## Azure (AKS), stack `azure-small`

All `az` commands here are syntax checked against Microsoft docs only (the CLI was not installed when they were written). Verified live: pending.

Prerequisites: `az login`, `az account set --subscription <id>`, `kubelogin` installed, an Entra ID group (its object ID in `adminGroupObjectIds`) that you belong to, resource providers registered (see the README), `Standard DSv5 Family vCPUs` quota. Do not enable Azure Policy or Deployment Safeguards on the subscription or cluster.

### Z1. Region, size and quota

Check before `pulumi up`:
```sh
az vm list-skus -l <region> --size Standard_D4s_v5 --query "[?restrictions==[]].name" -o tsv
az vm list-usage -l <region> --query "[?contains(name.value,'DSv5')]" -o table
az aks get-versions -l <region> -o table
```
Pass: the SKU is listed for your zone, the DSv5 family has free vCPUs for the size (see node counts in `iac/pulumi/src/sizes.ts`), and 1.37 is in the version list.

### Z2. The NAT egress IP is on the authorized list, and you can reach the API

After `pulumi up`: `kubectl --kubeconfig $KUBECONFIG get nodes` must work (it uses `kubelogin` and your `az login`). Then:
```sh
az aks show -g kubeclaw-$STACK -n <cluster> --query apiServerAccessProfile.authorizedIpRanges
```
It must list your `/32` and the NAT gateway public IP. Nodes joining the cluster is the proof that the NAT IP works.

### Z3. AKS has no startup taint: does the race matter?

Why it matters: on GKE and EKS a new node carries a taint that keeps workloads off it until node-prep has set `proxy_arp`. AKS cannot do this here (the pinned Pulumi provider has no field for node initialization taints, and a normal AKS taint is permanent). So a new node can accept pods a few seconds early.
Check:
1. `kubectl get nodes -L kubeclaw.ai/pool` and `kubectl get nodes -o json | jq '[.items[] | select(.spec.taints != null)] | length'`. Only the AKS spot taint may appear, and not on a default stack.
2. Scale the workers pool by one: `az aks nodepool scale -g kubeclaw-$STACK --cluster-name <cluster> -n workers -c 2`.
3. As soon as the node is Ready, run `kubectl get pods -A -o wide --field-selector spec.nodeName=<new-node>`, and later compare the time the first non-system pod started with the time the node got `kubeclaw.ai/proxy-arp=1`.
Pass: the annotation appears within about 30 seconds and no workload pod started before it. If a pod did start first, record by how long. That decides whether the preview taint feature flag work is needed (`NodeInitializationTaintsPreview`, waiting on a provider release).

### Z4. Storage: `managed-csi` (AKS built-in) is the only default and the IaC does not manage it

Check:
```sh
kubectl get sc
kubectl get sc managed-csi -o yaml | grep -E 'is-default-class|provisioner|managed-by'
```
Pass: `managed-csi` with provisioner `disk.csi.azure.com` is the only `(default)` class, and `handoff.sh` reports exactly one default StorageClass, `managed-csi`. The IaC creates no StorageClass on Azure (`storage.adopt: "existing"`), so `pulumi stack --show-urns | grep StorageClass` must print nothing and `pulumi up` raised no StorageClass error. Nothing was demoted: `managed-csi-premium` stays non-default. Wait 10 minutes, or restart the cluster add-on pods, and check `managed-csi` is still the only default. Run `pulumi up` again: no changes.

### Z5. Cilium NetworkPolicy and API reachability

Run X1. Also check the CNI: `kubectl -n kube-system get pods -l k8s-app=cilium` all Ready.

### Z6. S3Proxy gateway (Azure Blob has no S3 API, so an in-cluster gateway translates)

Run these in order. Stop and record the error at the first failure.
1. Starts as non-root with a read-only filesystem: `kubectl -n <s3proxy-namespace> get pods` Ready; `kubectl -n <s3proxy-namespace> logs deploy/<s3proxy> | tail -50` shows it listening. Find the namespace with `kubectl get ns | grep s3proxy`. A crash loop here points at the image user or the read-only filesystem.
2. TLS keystore loads: the logs show the HTTPS connector started, and from a debug pod `openssl s_client -connect <s3proxy-service>:<port> -CAfile ca.crt` (CA from `kubeclaw-objectstore-ca`) reports `Verify return code: 0 (ok)`.
3. Workload Identity token exchange works: with the default `authMode: workload-identity` the pod logs must show no `AuthenticationFailed` or `AADSTS` errors on first use. If they do, check the service account annotation and the federated credential: `az identity federated-credential list --identity-name <identity> -g kubeclaw-$STACK`.
4. SigV4 with the region string we publish: use an S3 client pointed at the in-cluster endpoint with the static key pair from the Secret, for example `aws s3api list-objects-v2 --endpoint-url https://<s3proxy-service>:<port> --bucket <container> --ca-bundle ca.crt`. Record which region value the gateway accepts.
5. Multipart upload with non-MD5 ETags: upload a file larger than 100 MB (`aws s3 cp bigfile s3://<container>/probe --endpoint-url ... --ca-bundle ca.crt`), then download it and compare checksums. This proves the KubeClaw client will not choke on the ETag format. A full proof needs the KubeClaw client itself (blocked on U9).
6. Storage account network rule: from a node, the account must be reachable, and from outside it must not be. `az storage account show -n <account> --query networkRuleSet`. Confirm the virtual network rule names the node subnet and the default action is `Deny`, then `az storage blob list --account-name <account> -c <container> --auth-mode login` from your laptop must be refused (unless you added your IP).
7. Image provenance: the gateway uses a community `alpine/openssl` image to build the keystore. Decide whether that is acceptable, or mirror and pin it by digest: `kubectl -n <s3proxy-namespace> get deploy -o jsonpath='{..image}'`.
8. Fallback if step 3 fails: set `objectStore.authMode: account-key` in the stack file and run `pulumi up`. This turns shared-key access on for the account, so note it as a downgrade.

### Z7. Spot pools (only if you set `workerSpot: true` on `azure-large`)

AKS adds a permanent `kubernetes.azure.com/scalesetpriority=spot:NoSchedule` taint to Spot pools, and nothing in KubeClaw tolerates it yet. Check `kubectl get nodes -o json | jq '.items[].spec.taints'`. Expect pods not to schedule there. This is a known gap, so leave Spot off for the live test.

### Z8. Destroy leaves nothing

Remove the resource group lock first on `medium` and `large` (`deletionProtection: false`, then `pulumi up`). After `pulumi destroy --stack azure-small` run the Azure orphan checks in [runbooks/destroy.md](runbooks/destroy.md): `az group show -n kubeclaw-$STACK` must report not found, and so must the node resource group (`MC_...`). Check public IPs, NAT gateways, managed disks and the storage account.

---

## After the run

- Put the evidence directory in your notes, grep it for key-looking strings, then share it.
- Report results back so the open items in `iac/README.md` (Status section) can be removed or rewritten. Items that FAIL need a code or doc fix.
