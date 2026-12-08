import * as gcp from "@pulumi/gcp";
import * as k8s from "@pulumi/kubernetes";
import * as pulumi from "@pulumi/pulumi";
import type { GcpConfig } from "../../config.js";
import { clusterLocation } from "./cluster.js";
import { gkeContextName, gkeKubeconfig } from "./kubeconfig.js";
import { gcpMachineType } from "./machines.js";
import { GkeCluster, type GkeClusterArgs } from "./cluster.js";
import { GkeNodePools, type GkeNodePoolsArgs } from "./nodepools.js";
import { GCS_CA_ROOTS_PEM } from "./ca-roots.js";
import { GcsObjectStore, type GcsObjectStoreArgs } from "./objectstore.js";
import { GcpNetwork, type GcpNetworkArgs } from "./network.js";
import type { CloudProvider, ClusterResult, ClusterSpec } from "../../types.js";

export interface GcpProviderOptions {
  /** GCP project; defaults to the provider's `gcp:project` config. */
  project?: string;
  network?: Omit<GcpNetworkArgs, "region" | "project" | "tags">;
  cluster?: Pick<GkeClusterArgs, "deletionProtection" | "maintenanceStartTime">;
  nodePools?: Pick<GkeNodePoolsArgs, "imageType" | "bootDiskType">;
  objectStore?: Omit<GcsObjectStoreArgs, "spec" | "project">;
}

/** GKE default CSI StorageClass (PD CSI). MATRIX-0.3 R6. */
export const GKE_DEFAULT_STORAGE_CLASS = "standard-rwo";
export const GKE_STORAGE_PROVISIONER = "pd.csi.storage.gke.io";
/** Legacy in-tree default class on GKE that must be demoted so exactly one default remains. */
export const GKE_DEMOTE_DEFAULTS = ["standard"];

/** Network + GKE control plane (Phases 3.1 and 3.2). Node pools: provisionGkeNodePools (3.3). Object store and kubeconfig follow in 3.4 and 3.5. */
export function provisionGkeControlPlane(
  spec: ClusterSpec,
  options: GcpProviderOptions = {},
  opts?: pulumi.ComponentResourceOptions,
): { network: GcpNetwork; gke: GkeCluster } {
  const network = new GcpNetwork(
    `${spec.stack}-net`,
    {
      ...options.network,
      region: spec.region,
      project: options.project,
      tags: spec.tags,
    },
    opts,
  );
  const gke = new GkeCluster(
    `${spec.stack}-gke`,
    { ...options.cluster, spec, network, project: options.project },
    opts,
  );
  return { network, gke };
}

export function provisionGkeNodePools(
  spec: ClusterSpec,
  gke: GkeCluster,
  options: GcpProviderOptions = {},
  opts?: pulumi.ComponentResourceOptions,
): GkeNodePools {
  return new GkeNodePools(
    `${spec.stack}-pools`,
    { ...options.nodePools, spec, gke, project: options.project },
    opts,
  );
}

export function provisionGcsObjectStore(
  spec: ClusterSpec,
  options: GcpProviderOptions = {},
  opts?: pulumi.ComponentResourceOptions,
): GcsObjectStore {
  return new GcsObjectStore(
    `${spec.stack}-objstore`,
    { ...options.objectStore, spec, project: options.project },
    opts,
  );
}

/** Maps validated stack config onto provider options. */
export function gcpOptionsFromConfig(g: GcpConfig): GcpProviderOptions {
  return {
    project: g.project,
    network: {
      nodeCidr: g.nodeCidr,
      podCidr: g.podCidr,
      serviceCidr: g.serviceCidr,
      maxPodsPerNode: g.maxPodsPerNode,
      controlPlane: g.controlPlane,
    },
    cluster: { deletionProtection: g.deletionProtection },
  };
}

/** Default CA bundle for storage.googleapis.com: Google Trust Services roots (see ca-roots.ts). */
export const GCS_CA_DEFAULT = GCS_CA_ROOTS_PEM;

export function createGcpProvider(options: GcpProviderOptions = {}): CloudProvider {
  return {
    id: "gcp",
    machineType(pool) {
      return gcpMachineType(pool.vcpu, pool.memoryGiB);
    },
    provision(spec, opts): ClusterResult {
      const project = options.project ?? gcp.config.project;
      if (!project)
        throw new Error("GCP project is required (gcp.project or the gcp:project config)");
      const { gke } = provisionGkeControlPlane(spec, options, opts);
      const pools = provisionGkeNodePools(spec, gke, options, opts);
      const store = provisionGcsObjectStore(spec, options, opts);
      const { location } = clusterLocation(spec);
      const context = gkeContextName(project, location, spec.stack);
      const kubeconfig = gkeKubeconfig({
        context,
        endpoint: gke.cluster.endpoint,
        caCertificate: gke.cluster.masterAuth.clusterCaCertificate,
      });
      // The provider depends on the node pools, so baseline resources wait for nodes.
      const k8sProvider = new k8s.Provider(
        `${spec.stack}-gke`,
        { kubeconfig, context },
        { ...opts, dependsOn: [pools] },
      );
      return {
        clusterName: gke.cluster.name,
        kubeconfig,
        k8sProvider,
        cni: "dataplane-v2",
        defaultStorageClass: GKE_DEFAULT_STORAGE_CLASS,
        objectStore: store.result,
      };
    },
  };
}

export const gcpProvider: CloudProvider = createGcpProvider();
