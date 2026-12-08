/**
 * Cloud-agnostic size profiles (OVERVIEW section 7).
 *
 * PROVISIONAL: every number here (node counts, shapes, session estimates) is an estimate from the
 * Phase 0.4 resource budget. They are calibrated against the scale harness in Phase 5.5.
 */
import type { NodePoolSpec, NodeTaint, SizeName } from "./types.js";

/**
 * Transient taint removed by the node-prep DaemonSet once proxy_arp is set (OVERVIEW section 7).
 * The `startup-taint.cluster-autoscaler.kubernetes.io/` prefix makes the Cluster Autoscaler ignore the taint when
 * building node templates, so scale-from-zero works (upstream FAQ:
 * https://github.com/kubernetes/autoscaler/blob/master/cluster-autoscaler/FAQ.md, "Startup taints").
 * The name part is `kubeclaw-prep`, not `kubeclaw-node-prep`: the EKS API limits a taint key to 63 characters in
 * total, and the prefix alone is 47. Keep the whole key <= 63 characters.
 * GKE's built-in autoscaler: Google's docs do not mention this prefix (checked 2026-12-08); it is the upstream
 * autoscaler's convention, so honoring is expected but UNCONFIRMED until the 3.6 live run.
 */
export const STARTUP_TAINT: NodeTaint = {
  key: "startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep",
  value: "pending",
  effect: "NoSchedule",
};

export type Topology = "zonal" | "regional";

export interface SizeProfile {
  topology: Topology;
  pools: NodePoolSpec[];
}

const BOOT_DISK_GIB = 100;

function pool(
  role: "system" | "workers",
  vcpu: number,
  memoryGiB: number,
  minNodes: number,
  maxNodes: number,
  extraLabels: Record<string, string> = {},
  spot = false,
): NodePoolSpec {
  return {
    role,
    vcpu,
    memoryGiB,
    minNodes,
    maxNodes,
    bootDiskGiB: BOOT_DISK_GIB,
    spot,
    labels: { "kubeclaw.ai/pool": role, ...extraLabels },
    // No persistent worker taint in v1 (OVERVIEW section 7). Only the transient startup taint.
    taints: [{ ...STARTUP_TAINT }],
  };
}

export const SIZE_PROFILES: Record<SizeName, SizeProfile> = {
  small: {
    topology: "zonal",
    pools: [pool("system", 4, 16, 1, 1), pool("workers", 4, 16, 1, 2)],
  },
  medium: {
    topology: "regional",
    pools: [pool("system", 4, 16, 3, 3), pool("workers", 8, 32, 2, 6)],
  },
  large: {
    topology: "regional",
    pools: [pool("system", 8, 32, 3, 3), pool("workers", 16, 64, 3, 20)],
  },
};

/** Opt-in spot pool, large only, min 0 (OVERVIEW section 7 spot policy). Never used for the system pool. */
function spotWorkerPool(): NodePoolSpec {
  return pool("workers", 16, 64, 0, 20, { "kubeclaw.ai/capacity": "spot" }, true);
}

export function topologyForSize(size: SizeName): Topology {
  return SIZE_PROFILES[size].topology;
}

/** Deep-copied pools for a size, plus the opt-in spot pool (large only). */
export function poolsForSize(size: SizeName, opts: { workerSpot: boolean }): NodePoolSpec[] {
  const profile = SIZE_PROFILES[size];
  if (!profile) throw new Error(`unknown size '${String(size)}'`);
  if (opts.workerSpot && size !== "large") {
    throw new Error(`workerSpot is only offered for size=large (got '${size}')`);
  }
  const pools = profile.pools.map((p) => ({
    ...p,
    labels: { ...p.labels },
    taints: p.taints.map((t) => ({ ...t })),
  }));
  if (opts.workerSpot) pools.push(spotWorkerPool());
  return pools;
}
