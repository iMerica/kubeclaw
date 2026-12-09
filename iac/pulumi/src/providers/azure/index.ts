import * as k8s from "@pulumi/kubernetes";
import * as pulumi from "@pulumi/pulumi";
import type { AzureConfig } from "../../config.js";
import type { CloudProvider, ClusterResult, ClusterSpec, ObjectStoreResult } from "../../types.js";
import { AksCluster, type AksClusterArgs } from "./cluster.js";
import { aksContextName, aksKubeconfig } from "./kubeconfig.js";
import { azureMachineType } from "./machines.js";
import { AzureNetwork, type AzureNetworkArgs } from "./network.js";
import type { AzureBlobStoreArgs } from "./objectstore.js";
import { S3ProxyGateway } from "./s3proxy.js";
import { AksNodePools } from "./nodepools.js";

/** AKS default CSI StorageClass (Azure Disk CSI). MATRIX-0.3 R6. AKS overwrites its built-in classes. */
export const AKS_DEFAULT_STORAGE_CLASS = "managed-csi";
export const AKS_STORAGE_PROVISIONER = "disk.csi.azure.com";

export interface AzureProviderOptions {
  subscriptionId?: string;
  resourceGroupName?: string;
  network?: Pick<AzureNetworkArgs, "vnetCidr" | "podCidr" | "serviceCidr">;
  cluster?: Pick<
    AksClusterArgs,
    | "authorizedIpRanges"
    | "privateCluster"
    | "adminGroupObjectIds"
    | "disableLocalAccounts"
    | "skuTier"
    | "deletionProtection"
  >;
  /** Settings for the default object store (S3Proxy over Azure Blob, ADR-IAC-007). */
  s3proxy?: Pick<
    AzureBlobStoreArgs,
    | "authMode"
    | "accountName"
    | "bucketName"
    | "noncurrentRetentionDays"
    | "retentionDays"
    | "forceDestroy"
  > & { replicas?: number };
  /**
   * Replaces the default object store (tests, or an operator-supplied S3 endpoint). Default: the in-cluster
   * S3Proxy gateway over a ZRS Blob account (s3proxy.ts), since Azure Blob has no S3 API.
   */
  objectStore?: (ctx: {
    spec: ClusterSpec;
    network: AzureNetwork;
    aks: AksCluster;
    k8sProvider: k8s.Provider;
    subscriptionId: string;
    opts?: pulumi.ComponentResourceOptions;
  }) => ObjectStoreResult;
}

/** The Azure provider plus access to the gateway it created (for its CA bundle). */
export type AzureCloudProvider = CloudProvider & {
  /** Available after provision(); undefined when a custom objectStore factory is used. */
  s3proxy(): S3ProxyGateway | undefined;
};

/** Maps validated stack config onto provider options. */
export function azureOptionsFromConfig(a: AzureConfig): AzureProviderOptions {
  return {
    subscriptionId: a.subscriptionId,
    resourceGroupName: a.resourceGroupName,
    network: { vnetCidr: a.vnetCidr, podCidr: a.podCidr, serviceCidr: a.serviceCidr },
    cluster: {
      authorizedIpRanges: a.authorizedIpRanges,
      privateCluster: a.privateCluster,
      adminGroupObjectIds: a.adminGroupObjectIds,
      disableLocalAccounts: a.disableLocalAccounts,
      skuTier: a.skuTier,
      deletionProtection: a.deletionProtection,
    },
    s3proxy: a.objectStore,
  };
}

export function createAzureProvider(options: AzureProviderOptions = {}): AzureCloudProvider {
  let gateway: S3ProxyGateway | undefined;
  return {
    s3proxy: () => gateway,
    id: "azure",
    machineType(pool) {
      return azureMachineType(pool.vcpu, pool.memoryGiB);
    },
    provision(spec: ClusterSpec, opts?: pulumi.ComponentResourceOptions): ClusterResult {
      const { subscriptionId } = options;
      if (!subscriptionId)
        throw new Error("Azure provider needs azure.subscriptionId (stack config)");
      const network = new AzureNetwork(
        `${spec.stack}-net`,
        {
          ...options.network,
          location: spec.region,
          resourceGroupName: options.resourceGroupName ?? `kubeclaw-${spec.stack}`,
          tags: spec.tags,
        },
        opts,
      );
      const aks = new AksCluster(
        `${spec.stack}-aks`,
        { ...options.cluster, spec, network, subscriptionId },
        opts,
      );
      const pools = new AksNodePools(`${spec.stack}-pools`, { spec, aks, network }, opts);
      const context = aksContextName(spec.stack);
      const kubeconfig = aksKubeconfig({
        context,
        resourceGroupName: network.resourceGroup.name,
        clusterName: aks.cluster.name,
        fqdn: aks.privateCluster
          ? aks.cluster.privateFQDN.apply((f) => f ?? "")
          : aks.cluster.fqdn.apply((f) => f ?? ""),
      });
      // The provider waits for the node pools, so baseline resources get nodes.
      const k8sProvider = new k8s.Provider(
        `${spec.stack}-aks`,
        { kubeconfig, context },
        { ...opts, dependsOn: [pools] },
      );
      return {
        clusterName: aks.cluster.name,
        kubeconfig,
        k8sProvider,
        cni: "azure-cilium",
        defaultStorageClass: AKS_DEFAULT_STORAGE_CLASS,
        objectStore: options.objectStore
          ? options.objectStore({ spec, network, aks, k8sProvider, subscriptionId, opts })
          : (gateway = new S3ProxyGateway(
              `${spec.stack}-s3proxy`,
              { ...options.s3proxy, spec, network, aks, subscriptionId, k8sProvider },
              opts,
            )).result,
      };
    },
  };
}

/** Unconfigured default (registry placeholder): provision() fails until config is supplied. */
export const azureProvider: AzureCloudProvider = createAzureProvider();
