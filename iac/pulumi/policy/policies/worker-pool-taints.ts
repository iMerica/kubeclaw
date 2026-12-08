import type { ResourceValidationPolicy } from "@pulumi/policy";
import { T, asRecord, ofType, type Props } from "./util.js";

/**
 * OVERVIEW section 7 pool conventions (these win over the phase text): every pool carries the
 * transient startup taint startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep=pending:NoSchedule and a kubeclaw.ai/pool label of
 * system or workers. No persistent worker taint in v1 (MATRIX-0.3 section 4, Upstream ask U7).
 */
export const STARTUP_KEY = "startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep";
const POOL_LABEL = "kubeclaw.ai/pool";

interface Taint {
  key?: unknown;
  value?: unknown;
  effect?: unknown;
}

function norm(effect: unknown): string {
  return typeof effect === "string" ? effect.replace(/_/g, "").toLowerCase() : "";
}

function check(name: string, taints: unknown, labels: unknown, report: (m: string) => void): void {
  const list = (Array.isArray(taints) ? taints : []) as Taint[];
  // Compare by value, never by identity: the Pulumi analyzer hands out a fresh proxy per access.
  const isStartup = (t: Taint) =>
    t.key === STARTUP_KEY && t.value === "pending" && norm(t.effect) === "noschedule";
  if (!list.some(isStartup)) {
    report(`Node pool "${name}" must carry the startup taint ${STARTUP_KEY}=pending:NoSchedule.`);
  }
  for (const t of list) {
    if (isStartup(t)) continue;
    if (norm(t.effect) === "noschedule" || norm(t.effect) === "noexecute") {
      report(
        `Node pool "${name}" has persistent taint ${String(t.key)}: no persistent taints in v1 (nothing in KubeClaw tolerates them).`,
      );
    }
  }
  const pool = asRecord(labels)?.[POOL_LABEL];
  if (pool !== "system" && pool !== "workers") {
    report(`Node pool "${name}" must set label ${POOL_LABEL} to "system" or "workers".`);
  }
}

export const workerPoolTaints: ResourceValidationPolicy = {
  name: "worker-pool-taints",
  description:
    "Node pools carry the transient node-prep startup taint and a kubeclaw.ai/pool label, and no persistent taints.",
  enforcementLevel: "mandatory",
  validateResource: [
    ofType(T.gkeNodePool, (p: Props, args, report) => {
      const nc = asRecord(p["nodeConfig"]);
      check(args.name, nc?.["taints"], nc?.["labels"], report);
    }),
    ofType(T.eksNodeGroup, (p: Props, args, report) => {
      check(args.name, p["taints"], p["labels"], report);
    }),
  ],
};
