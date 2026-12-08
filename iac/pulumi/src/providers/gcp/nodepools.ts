/**
 * GKE node pools (Phase 3.3): one gcp.container.NodePool per NodePoolSpec.
 *
 * - Machine type from machines.ts (workers never below c3-standard-4).
 * - Every pool carries the transient startup taint from sizes.ts (removed by the node-prep DaemonSet,
 *   MATRIX-0.3 section 3) and NO persistent taint (MATRIX-0.3 section 4).
 * - proxy_arp: MATRIX-0.3 chose the cross-cloud node-prep DaemonSet only. GKE offers no startup scripts on
 *   managed pools and its sysctl allow-list excludes proxy_arp, so nothing is wired into node metadata here.
 * - Node image COS_CONTAINERD (MATRIX-0.3 R9); override with `imageType` (e.g. UBUNTU_CONTAINERD).
 * - The network tag NODE_TAG lets the master-to-node firewall rule from network.ts target these nodes.
 */
import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";
import type { ClusterSpec, NodePoolSpec, NodeTaint } from "../../types.js";
import type { GkeCluster } from "./cluster.js";
import { clusterLocation } from "./cluster.js";
import { GCP_DEFAULT_BOOT_DISK_TYPE, GCP_MIN_VCPU, gcpMachineType } from "./machines.js";
import { NODE_TAG } from "./network.js";

export const DEFAULT_NODE_IMAGE_TYPE = "COS_CONTAINERD";

/** Least-privilege roles for the node service account (logging, metrics, image pulls). */
export const NODE_SA_ROLES = [
  "roles/logging.logWriter",
  "roles/monitoring.metricWriter",
  "roles/monitoring.viewer",
  "roles/stackdriver.resourceMetadata.writer",
  "roles/artifactregistry.reader",
] as const;

export interface GkeNodePoolsArgs {
  spec: ClusterSpec;
  gke: GkeCluster;
  project?: string;
  imageType?: string;
  bootDiskType?: string;
}

const EFFECTS: Record<NodeTaint["effect"], string> = {
  NoSchedule: "NO_SCHEDULE",
  NoExecute: "NO_EXECUTE",
};

/** Stable, unique pool names (GKE limit: 40 chars). Spot pools get a `-spot` suffix. */
export function poolNames(pools: NodePoolSpec[]): string[] {
  const seen = new Map<string, number>();
  return pools.map((p) => {
    const base = p.spot ? `${p.role}-spot` : p.role;
    const n = (seen.get(base) ?? 0) + 1;
    seen.set(base, n);
    return n === 1 ? base : `${base}-${n}`;
  });
}

export class GkeNodePools extends pulumi.ComponentResource {
  public readonly serviceAccount: gcp.serviceaccount.Account;
  public readonly pools: gcp.container.NodePool[];

  constructor(name: string, args: GkeNodePoolsArgs, opts?: pulumi.ComponentResourceOptions) {
    super("kubeclaw:gcp:GkeNodePools", name, {}, opts);
    const { spec, gke } = args;
    const project = args.project ?? gcp.config.project;
    if (!project)
      throw new Error("GCP project is required (gcp.project or the gcp:project config)");
    const { location, nodeLocations } = clusterLocation(spec);

    // Account ids are 6 to 30 chars.
    const accountId = `${spec.stack.slice(0, 22)}-nodes`.replace(/^-+/, "n");
    this.serviceAccount = new gcp.serviceaccount.Account(
      `${name}-sa`,
      {
        project: args.project,
        accountId,
        displayName: `KubeClaw GKE nodes (${spec.stack})`,
      },
      { parent: this },
    );
    const roles = NODE_SA_ROLES.map(
      (role) =>
        new gcp.projects.IAMMember(
          `${name}-sa-${role.split("/")[1]!.replace(/\./g, "-")}`,
          {
            project,
            role,
            member: pulumi.interpolate`serviceAccount:${this.serviceAccount.email}`,
          },
          { parent: this },
        ),
    );

    const names = poolNames(spec.pools);
    this.pools = spec.pools.map((p, i) => {
      if (p.role === "workers" && p.vcpu < GCP_MIN_VCPU) {
        throw new Error(`worker pool below c3-standard-4 is not supported (${p.vcpu} vCPU)`);
      }
      return new gcp.container.NodePool(
        `${name}-${names[i]}`,
        {
          name: names[i]!,
          project: args.project,
          cluster: gke.cluster.name,
          location,
          nodeLocations,
          version: spec.k8sVersion,
          autoscaling: {
            totalMinNodeCount: p.minNodes,
            totalMaxNodeCount: p.maxNodes,
            locationPolicy: p.spot ? "ANY" : "BALANCED",
          },
          management: { autoRepair: true, autoUpgrade: true },
          upgradeSettings: { strategy: "SURGE", maxSurge: 1, maxUnavailable: 0 },
          nodeConfig: {
            machineType: gcpMachineType(p.vcpu, p.memoryGiB),
            diskType: args.bootDiskType ?? GCP_DEFAULT_BOOT_DISK_TYPE,
            diskSizeGb: p.bootDiskGiB,
            imageType: args.imageType ?? DEFAULT_NODE_IMAGE_TYPE,
            spot: p.spot,
            labels: { ...p.labels },
            taints: p.taints.map((t) => ({
              key: t.key,
              value: t.value,
              effect: EFFECTS[t.effect],
            })),
            tags: [NODE_TAG],
            serviceAccount: this.serviceAccount.email,
            oauthScopes: ["https://www.googleapis.com/auth/cloud-platform"],
            workloadMetadataConfig: { mode: "GKE_METADATA" },
            shieldedInstanceConfig: { enableSecureBoot: true, enableIntegrityMonitoring: true },
            resourceLabels: { ...spec.tags },
          },
        },
        { parent: this, dependsOn: [gke, ...roles] },
      );
    });

    this.registerOutputs({ poolNames: this.pools.map((p) => p.name) });
  }
}
