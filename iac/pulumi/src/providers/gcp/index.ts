import * as pulumi from "@pulumi/pulumi";
import { gcpMachineType } from "./machines.js";
import { GkeCluster, type GkeClusterArgs } from "./cluster.js";
import { GcpNetwork, type GcpNetworkArgs } from "./network.js";
import type { CloudProvider, ClusterSpec } from "../../types.js";

export interface GcpProviderOptions {
  /** GCP project; defaults to the provider's `gcp:project` config. */
  project?: string;
  network?: Omit<GcpNetworkArgs, "region" | "project" | "tags">;
  cluster?: Pick<GkeClusterArgs, "deletionProtection" | "maintenanceStartTime">;
}

/** Network + GKE control plane (Phases 3.1 and 3.2). Node pools, object store and kubeconfig follow in 3.3 to 3.5. */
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

export function createGcpProvider(options: GcpProviderOptions = {}): CloudProvider {
  return {
    id: "gcp",
    machineType(pool) {
      return gcpMachineType(pool.vcpu, pool.memoryGiB);
    },
    provision(spec, opts) {
      provisionGkeControlPlane(spec, options, opts);
      // Node pools (3.3), object store (3.4), kubeconfig + baseline (3.5) are not wired yet.
      throw new Error("GCP provider: node pools, object store and kubeconfig land in 3.3 to 3.5");
    },
  };
}

export const gcpProvider: CloudProvider = createGcpProvider();
