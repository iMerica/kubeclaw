import type { StackConfig } from "./config.js";
import { GCP_MIN_VCPU } from "./providers/gcp/machines.js";
import { poolsForSize } from "./sizes.js";
import type { ClusterSpec, NodePoolSpec } from "./types.js";

/** Validate merged pools. Throws one Error listing every problem. */
export function validatePools(cloud: StackConfig["cloud"], pools: NodePoolSpec[]): void {
  const errs: string[] = [];
  pools.forEach((p, i) => {
    const id = `pool[${i}] (${p.role}${p.spot ? ", spot" : ""})`;
    if (p.minNodes > p.maxNodes)
      errs.push(`${id}: minNodes ${p.minNodes} > maxNodes ${p.maxNodes}`);
    if (p.role === "system" && p.minNodes < 1) errs.push(`${id}: system pool needs minNodes >= 1`);
    if (cloud === "gcp" && p.vcpu < GCP_MIN_VCPU) {
      errs.push(`${id}: ${p.vcpu} vCPU is below the GCP c3-standard-4 floor`);
    }
  });
  if (errs.length) throw new Error(`Invalid pool configuration:\n  - ${errs.join("\n  - ")}`);
}

/** Pure function: validated config -> ClusterSpec. Applies per-pool overrides on top of the profile. */
export function buildClusterSpec(stack: string, cfg: StackConfig): ClusterSpec {
  const pools: NodePoolSpec[] = poolsForSize(cfg.size, { workerSpot: cfg.workerSpot }).map((p) => ({
    ...p,
    // The opt-in spot pool keeps its own scaling bounds; overrides target the on-demand pools.
    ...(p.spot ? {} : (cfg.poolOverrides?.[p.role] ?? {})),
    // AKS cannot carry the removable startup taint (see providers/azure/nodepools.ts), so the spec, and the
    // handoff built from it, must not claim it.
    ...(cfg.cloud === "azure" ? { taints: [] } : {}),
  }));
  validatePools(cfg.cloud, pools);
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
