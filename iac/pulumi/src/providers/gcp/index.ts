import * as pulumi from "@pulumi/pulumi";
import { gcpMachineType } from "./machines.js";
import { GkeCluster, type GkeClusterArgs } from "./cluster.js";
import { GkeNodePools, type GkeNodePoolsArgs } from "./nodepools.js";
import { GcsObjectStore, type GcsObjectStoreArgs } from "./objectstore.js";
import { GcpNetwork, type GcpNetworkArgs } from "./network.js";
import type { CloudProvider, ClusterSpec } from "../../types.js";

export interface GcpProviderOptions {
  /** GCP project; defaults to the provider's `gcp:project` config. */
  project?: string;
  network?: Omit<GcpNetworkArgs, "region" | "project" | "tags">;
  cluster?: Pick<GkeClusterArgs, "deletionProtection" | "maintenanceStartTime">;
  nodePools?: Pick<GkeNodePoolsArgs, "imageType" | "bootDiskType">;
  objectStore?: Omit<GcsObjectStoreArgs, "spec" | "project">;
}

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

export function createGcpProvider(options: GcpProviderOptions = {}): CloudProvider {
  return {
    id: "gcp",
    machineType(pool) {
      return gcpMachineType(pool.vcpu, pool.memoryGiB);
    },
    provision(spec, opts) {
      const { gke } = provisionGkeControlPlane(spec, options, opts);
      provisionGkeNodePools(spec, gke, options, opts);
      provisionGcsObjectStore(spec, options, opts);
      // Kubeconfig + baseline (3.5) are not wired yet.
      throw new Error("GCP provider: kubeconfig and baseline land in 3.5");
    },
  };
}

export const gcpProvider: CloudProvider = createGcpProvider();
