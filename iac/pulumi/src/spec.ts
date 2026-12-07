import type { StackConfig } from "./config.js";
import { poolsForSize } from "./sizes.js";
import type { ClusterSpec, NodePoolSpec } from "./types.js";

/** Pure function: validated config -> ClusterSpec. Applies per-pool overrides. */
export function buildClusterSpec(stack: string, cfg: StackConfig): ClusterSpec {
  const pools: NodePoolSpec[] = poolsForSize(cfg.size, { workerSpot: cfg.workerSpot }).map((p) => ({
    ...p,
    ...(cfg.poolOverrides?.[p.role] ?? {}),
  }));
  return {
    stack,
    cloud: cfg.cloud,
    region: cfg.region,
    zones: cfg.zones ?? [],
    k8sVersion: cfg.k8sVersion,
    size: cfg.size,
    pools,
    tags: { "managed-by": "kubeclaw-iac", ...cfg.tags },
  };
}
