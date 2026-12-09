/**
 * AKS node pools (Phase 6.2). The system pool is declared inline on the ManagedCluster (AKS requires one at
 * creation); every other pool is a separate azure-native AgentPool (see AksNodePools below).
 *
 * Conventions mirror providers/gcp and providers/aws:
 * - Labels from the spec (kubeclaw.ai/pool, kubeclaw.ai/capacity=spot).
 * - Autoscaling per pool (AKS cluster autoscaler, built in; no add-on to install).
 * - NO taints are sent. The spec's transient startup taint (OVERVIEW section 7) cannot be expressed:
 *   azure-native 3.32.0 only exposes `nodeTaints`, which AKS treats as PERMANENT (it cannot be removed through the
 *   Kubernetes API, 6.1 R4). The removable variant is "node initialization taints" (preview feature flag
 *   NodeInitializationTaintsPreview), which azure-native 3.32.0 does not expose per pool (grep of the package
 *   found no `nodeInitializationTaints` field, 2026-12-09). Sending the startup taint as `nodeTaints` would
 *   strand every node, so AKS pools carry no startup taint and the node-prep DaemonSet's taint removal is a
 *   no-op there (it is idempotent). Consequence: pods can be scheduled on a node before proxy_arp is set.
 *   Revisit when azure-native exposes the field (follow-up, 6.4).
 * - Spot is opt-in via the spec (large only, min 0). AKS itself adds the permanent taint
 *   kubernetes.azure.com/scalesetpriority=spot:NoSchedule on Spot pools; it cannot be disabled, so nothing schedules
 *   there without a toleration (Upstream ask U7). That is why the spot pool stays off by default.
 * - Private nodes (no node public IPs), managed OS disk of at least 128 GiB (Dsv5 has no ephemeral OS disk),
 *   Ubuntu node image, no custom sysctls (proxy_arp is not in the AKS sysctl allow-list; node-prep handles it).
 */
import * as azure from "@pulumi/azure-native";
import * as pulumi from "@pulumi/pulumi";
import type { ClusterSpec, NodePoolSpec } from "../../types.js";
import { AZURE_OS_DISK_TYPE, azureMachineType, azureOsDiskGiB } from "./machines.js";
import type { AksCluster } from "./cluster.js";
import type { AzureNetwork } from "./network.js";

/** Max pods per node. Overlay would allow 250; 110 matches the other clouds. */
export const AZURE_MAX_PODS_PER_NODE = 110;

/**
 * AKS pool names: lowercase alphanumerics, at most 12 characters. Roles become `system`, `workers` and the
 * spot pool `workersspot`; duplicates get a numeric suffix.
 */
export function poolNames(pools: NodePoolSpec[]): string[] {
  const seen = new Map<string, number>();
  return pools.map((p) => {
    const base = p.spot ? `${p.role}spot` : p.role;
    const n = (seen.get(base) ?? 0) + 1;
    seen.set(base, n);
    return n === 1 ? base : `${base}${n}`;
  });
}

export interface PoolContext {
  spec: ClusterSpec;
  subnetId: pulumi.Input<string>;
  /** Zones for the pool ("1".."3"). Empty means no zone pin. */
  zones: string[];
}

/** Fields shared by the inline system pool profile and the standalone AgentPool. Pure, no cloud calls. */
export function poolInputs(p: NodePoolSpec, ctx: PoolContext) {
  return {
    mode: p.role === "system" ? "System" : "User",
    type: "VirtualMachineScaleSets",
    vmSize: azureMachineType(p.vcpu, p.memoryGiB),
    osType: "Linux",
    osSKU: "Ubuntu",
    osDiskType: AZURE_OS_DISK_TYPE,
    osDiskSizeGB: azureOsDiskGiB(p.bootDiskGiB),
    orchestratorVersion: ctx.spec.k8sVersion,
    vnetSubnetID: ctx.subnetId,
    availabilityZones: ctx.zones.length ? [...ctx.zones] : undefined,
    enableNodePublicIP: false,
    enableAutoScaling: true,
    count: p.minNodes,
    minCount: p.minNodes,
    maxCount: p.maxNodes,
    maxPods: AZURE_MAX_PODS_PER_NODE,
    nodeLabels: { ...p.labels },
    scaleDownMode: "Delete",
    upgradeSettings: { maxSurge: "1" },
    ...(p.spot
      ? { scaleSetPriority: "Spot", scaleSetEvictionPolicy: "Delete", spotMaxPrice: -1 }
      : { scaleSetPriority: "Regular" }),
  };
}

/** The single system pool is part of the cluster resource. */
export function systemPool(spec: ClusterSpec): NodePoolSpec {
  const sys = spec.pools.filter((p) => p.role === "system");
  if (sys.length !== 1) throw new Error(`AKS needs exactly one system pool (got ${sys.length})`);
  return sys[0]!;
}

export interface AksNodePoolsArgs {
  spec: ClusterSpec;
  aks: AksCluster;
  network: AzureNetwork;
}

/** Every non-system pool as an AgentPool on the cluster. */
export class AksNodePools extends pulumi.ComponentResource {
  public readonly pools: azure.containerservice.AgentPool[];

  constructor(name: string, args: AksNodePoolsArgs, opts?: pulumi.ComponentResourceOptions) {
    super("kubeclaw:azure:AksNodePools", name, {}, opts);
    const { spec, aks, network } = args;
    const names = poolNames(spec.pools);
    const tags = { ...spec.tags, "kubeclaw.ai/managed-by": "kubeclaw-iac" };
    this.pools = spec.pools
      .map((p, i) => ({ p, pname: names[i]! }))
      .filter(({ p }) => p.role !== "system")
      .map(
        ({ p, pname }) =>
          new azure.containerservice.AgentPool(
            `${name}-${pname}`,
            {
              ...poolInputs(p, {
                spec,
                subnetId: network.nodeSubnet.id,
                zones: spec.zones,
              }),
              agentPoolName: pname,
              resourceName: aks.cluster.name,
              resourceGroupName: network.resourceGroup.name,
              tags: { ...tags, "kubeclaw.ai/pool": p.role },
            },
            {
              parent: this,
              dependsOn: [aks],
              // The AKS autoscaler owns `count` after creation.
              ignoreChanges: ["count"],
            },
          ),
      );
    this.registerOutputs({ pools: this.pools.map((p) => p.name) });
  }
}
