import * as k8s from "@pulumi/kubernetes";
import * as pulumi from "@pulumi/pulumi";
import type { AzureConfig } from "../../config.js";
import type { CloudProvider, ClusterResult, ClusterSpec, ObjectStoreResult } from "../../types.js";
import { AksCluster, type AksClusterArgs } from "./cluster.js";
import { aksContextName, aksKubeconfig } from "./kubeconfig.js";
import { azureMachineType } from "./machines.js";
import { AzureNetwork, type AzureNetworkArgs } from "./network.js";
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
  /**
   * Object store factory. Supplied by Phase 6.3 (ADR-IAC-007, in-cluster S3Proxy over Azure Blob). Azure Blob
   * has no S3 API, so there is no honest default: provision() fails until it is wired.
   */
  objectStore?: (ctx: {
    spec: ClusterSpec;
    network: AzureNetwork;
    aks: AksCluster;
    k8sProvider: k8s.Provider;
    opts?: pulumi.ComponentResourceOptions;
  }) => ObjectStoreResult;
}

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
  };
}

export function createAzureProvider(options: AzureProviderOptions = {}): CloudProvider {
  return {
    id: "azure",
    machineType(pool) {
      return azureMachineType(pool.vcpu, pool.memoryGiB);
    },
    provision(spec: ClusterSpec, opts?: pulumi.ComponentResourceOptions): ClusterResult {
      const { subscriptionId } = options;
      if (!subscriptionId)
        throw new Error("Azure provider needs azure.subscriptionId (stack config)");
      if (!options.objectStore) {
        throw new Error(
          "Azure object store is not wired yet (Phase 6.3, ADR-IAC-007): Azure Blob has no S3 API",
        );
      }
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
        objectStore: options.objectStore({ spec, network, aks, k8sProvider, opts }),
      };
    },
  };
}

/** Unconfigured default (registry placeholder): provision() fails until config is supplied. */
export const azureProvider: CloudProvider = createAzureProvider();
