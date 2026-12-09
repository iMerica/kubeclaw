/**
 * Azure Blob backing store for the S3Proxy gateway (Phase 6.3, ADR-IAC-007).
 *
 * Azure Blob has no S3 API, so this module only creates the data plane: a hardened ZRS storage account,
 * one private container (the S3 "bucket") and the identity S3Proxy uses to reach it. The S3-compatible
 * endpoint and keys live in s3proxy.ts.
 *
 * Hardening: HTTPS only, TLS 1.2 minimum, no public blob access, no cross-tenant replication, default network
 * action Deny with the AKS node subnet admitted via a service endpoint, versioning plus soft delete.
 * Shared-key access is OFF in workload-identity mode (default). The `account-key` mode is the fallback if
 * Workload Identity does not work live: it turns shared-key access on and exposes the key to S3Proxy.
 *
 * Lifecycle mirrors the GCS/S3 safe defaults (OVERVIEW section 10, 2026-12-08): 30 day noncurrent-version
 * cleanup, no live-object expiry unless `retentionDays` is set, no deletion on destroy for medium and large.
 * Azure measures a version's age from its creation (write) time, not from when it became noncurrent: a version
 * of a long-lived object can be cleaned up sooner than GCS/S3 would. Azure also drops uncommitted blocks after
 * 7 days by itself, so there is no abort-incomplete-multipart rule.
 */
import * as azure from "@pulumi/azure-native";
import * as pulumi from "@pulumi/pulumi";
import * as random from "@pulumi/random";
import type { ClusterSpec } from "../../types.js";
import type { AksCluster } from "./cluster.js";
import type { AzureNetwork } from "./network.js";

export const DEFAULT_NONCURRENT_RETENTION_DAYS = 30;
/** Soft-delete window for blobs and containers (safe default). */
export const SOFT_DELETE_DAYS = 7;
/** Built-in role "Storage Blob Data Contributor" (container scope). */
export const BLOB_DATA_CONTRIBUTOR_ROLE_ID = "ba92f5b4-2d11-453d-a403-e96b0029c9fe";
/** Built-in role "Storage Blob Delegator" (account scope; needed for user delegation keys, so server-side copies). */
export const BLOB_DELEGATOR_ROLE_ID = "db58b8e5-c6ad-4a2a-8342-4190687cbf4a";
/** Service account S3Proxy runs as; the federated credential subject must name it. */
export const S3PROXY_SERVICE_ACCOUNT = "s3proxy";
export const WI_AUDIENCE = "api://AzureADTokenExchange";

export type BackendAuthMode = "workload-identity" | "account-key";

/** 3 to 24 chars, lowercase alphanumeric, globally unique: `kc` + sanitized stack (<= 16) + 6 random chars. */
export function storageAccountName(stack: string, suffix: string): string {
  const base = stack.toLowerCase().replace(/[^a-z0-9]/g, "");
  return (
    `kc${base}`.slice(0, 16) +
    suffix
      .toLowerCase()
      .replace(/[^a-z0-9]/g, "")
      .slice(0, 6)
  );
}

/** Container (S3 bucket) name: 3 to 63 chars, lowercase letters, digits and single hyphens. */
export function containerName(stack: string): string {
  const base = `${stack.toLowerCase().replace(/[^a-z0-9-]/g, "-")}-snapshots`
    .replace(/-{2,}/g, "-")
    .replace(/^-+/, "");
  return base.slice(0, 63).replace(/-+$/, "");
}

export interface AzureBlobStoreArgs {
  spec: ClusterSpec;
  network: AzureNetwork;
  aks: AksCluster;
  subscriptionId: string;
  /** Default workload-identity. account-key is the fallback (shared-key access stays on). */
  authMode?: BackendAuthMode;
  /** Override the generated storage account name (global, 3 to 24 lowercase alphanumerics). */
  accountName?: string;
  /** Override the container (bucket) name. */
  bucketName?: string;
  /** Days to keep noncurrent versions. Default 30. */
  noncurrentRetentionDays?: number;
  /** Opt-in: delete LIVE blobs older than this many days (1 to 90). Unset by default. */
  retentionDays?: number;
  /** Allow `pulumi destroy` to delete the account with data. Default true for small, false (lock) otherwise. */
  forceDestroy?: boolean;
}

export class AzureBlobStore extends pulumi.ComponentResource {
  public readonly account: azure.storage.StorageAccount;
  public readonly container: azure.storage.BlobContainer;
  public readonly blobService: azure.storage.BlobServiceProperties;
  public readonly lifecycle: azure.storage.ManagementPolicy;
  public readonly identity: azure.managedidentity.UserAssignedIdentity;
  public readonly authMode: BackendAuthMode;
  public readonly accountName: pulumi.Output<string>;
  public readonly bucket: pulumi.Output<string>;
  /** https://<account>.blob.core.windows.net */
  public readonly blobEndpoint: pulumi.Output<string>;
  /** Secret. Only set in account-key mode. */
  public readonly accountKey?: pulumi.Output<string>;

  constructor(name: string, args: AzureBlobStoreArgs, opts?: pulumi.ComponentResourceOptions) {
    super("kubeclaw:azure:BlobStore", name, {}, opts);
    const { spec, network } = args;
    const child = { parent: this };
    this.authMode = args.authMode ?? "workload-identity";
    const noncurrentDays = args.noncurrentRetentionDays ?? DEFAULT_NONCURRENT_RETENTION_DAYS;
    const retentionDays = args.retentionDays;
    if (
      retentionDays !== undefined &&
      (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 90)
    )
      throw new Error(`retentionDays must be an integer in 1..90, got ${retentionDays}`);
    if (!Number.isInteger(noncurrentDays) || noncurrentDays < 1)
      throw new Error(`noncurrentRetentionDays must be a positive integer, got ${noncurrentDays}`);
    const tags = { ...spec.tags, "kubeclaw.ai/managed-by": "kubeclaw-iac" };
    const rg = network.resourceGroup.name;

    const suffix = new random.RandomString(
      `${name}-suffix`,
      { length: 6, upper: false, special: false, keepers: { stack: spec.stack } },
      child,
    );
    const acctName =
      args.accountName ?? suffix.result.apply((s) => storageAccountName(spec.stack, s));
    const keyMode = this.authMode === "account-key";

    this.account = new azure.storage.StorageAccount(
      `${name}-account`,
      {
        accountName: acctName,
        resourceGroupName: rg,
        location: network.resourceGroup.location,
        kind: "StorageV2",
        sku: { name: "Standard_ZRS" },
        accessTier: "Hot",
        enableHttpsTrafficOnly: true,
        minimumTlsVersion: "TLS1_2",
        allowBlobPublicAccess: false,
        allowSharedKeyAccess: keyMode,
        defaultToOAuthAuthentication: !keyMode,
        allowCrossTenantReplication: false,
        publicNetworkAccess: "Enabled",
        networkRuleSet: {
          defaultAction: "Deny",
          bypass: "AzureServices",
          virtualNetworkRules: [
            { virtualNetworkResourceId: network.nodeSubnet.id, action: "Allow" },
          ],
        },
        tags,
      },
      { ...child, dependsOn: [network] },
    );
    this.accountName = this.account.name;
    this.blobEndpoint = pulumi.interpolate`https://${this.account.name}.blob.core.windows.net`;

    this.blobService = new azure.storage.BlobServiceProperties(
      `${name}-blobservice`,
      {
        accountName: this.account.name,
        resourceGroupName: rg,
        isVersioningEnabled: true,
        deleteRetentionPolicy: { enabled: true, days: SOFT_DELETE_DAYS },
        containerDeleteRetentionPolicy: { enabled: true, days: SOFT_DELETE_DAYS },
      },
      child,
    );

    this.container = new azure.storage.BlobContainer(
      `${name}-container`,
      {
        accountName: this.account.name,
        resourceGroupName: rg,
        containerName: args.bucketName ?? containerName(spec.stack),
        publicAccess: "None",
      },
      { ...child, dependsOn: [this.blobService] },
    );
    this.bucket = this.container.name;

    this.lifecycle = new azure.storage.ManagementPolicy(
      `${name}-lifecycle`,
      {
        accountName: this.account.name,
        resourceGroupName: rg,
        managementPolicyName: "default",
        policy: {
          rules: [
            {
              name: "noncurrent-versions",
              type: "Lifecycle",
              enabled: true,
              definition: {
                filters: { blobTypes: ["blockBlob"] },
                actions: {
                  version: { delete: { daysAfterCreationGreaterThan: noncurrentDays } },
                  ...(retentionDays === undefined
                    ? {}
                    : {
                        baseBlob: { delete: { daysAfterModificationGreaterThan: retentionDays } },
                      }),
                },
              },
            },
          ],
        },
      },
      { ...child, dependsOn: [this.blobService] },
    );

    if (!(args.forceDestroy ?? spec.size === "small")) {
      new azure.authorization.ManagementLockByScope(
        `${name}-lock`,
        {
          scope: this.account.id,
          level: "CanNotDelete",
          notes:
            "KubeClaw IaC: the account holds cluster snapshots. Remove the lock before pulumi destroy.",
        },
        { ...child, dependsOn: [this.container] },
      );
    }

    // The identity exists in both modes (cheap); in account-key mode it just has no consumer.
    this.identity = new azure.managedidentity.UserAssignedIdentity(
      `${name}-identity`,
      { resourceGroupName: rg, location: network.resourceGroup.location, tags },
      child,
    );
    const roleDef = (id: string) =>
      `/subscriptions/${args.subscriptionId}/providers/Microsoft.Authorization/roleDefinitions/${id}`;
    new azure.authorization.RoleAssignment(
      `${name}-blob-contributor`,
      {
        principalId: this.identity.principalId,
        principalType: "ServicePrincipal",
        roleDefinitionId: roleDef(BLOB_DATA_CONTRIBUTOR_ROLE_ID),
        // Container scope only, never the whole account.
        scope: this.container.id,
      },
      child,
    );
    new azure.authorization.RoleAssignment(
      `${name}-blob-delegator`,
      {
        principalId: this.identity.principalId,
        principalType: "ServicePrincipal",
        roleDefinitionId: roleDef(BLOB_DELEGATOR_ROLE_ID),
        scope: this.account.id,
      },
      child,
    );
    new azure.managedidentity.FederatedIdentityCredential(
      `${name}-federated`,
      {
        resourceGroupName: rg,
        resourceName: this.identity.name,
        issuer: args.aks.cluster.oidcIssuerProfile.apply((p) => p?.issuerURL ?? ""),
        subject: `system:serviceaccount:${S3PROXY_NAMESPACE}:${S3PROXY_SERVICE_ACCOUNT}`,
        audiences: [WI_AUDIENCE],
      },
      child,
    );

    if (keyMode) {
      this.accountKey = pulumi.secret(
        pulumi
          .all([rg, this.account.name])
          .apply(([resourceGroupName, accountName]) =>
            azure.storage.listStorageAccountKeys({ resourceGroupName, accountName }),
          )
          .apply((r) => r.keys[0]?.value ?? ""),
      );
    }
    this.registerOutputs({ bucket: this.bucket, accountName: this.accountName });
  }
}

/** IaC-owned namespace for the S3Proxy gateway (see s3proxy.ts). */
export const S3PROXY_NAMESPACE = "iac-s3proxy";
