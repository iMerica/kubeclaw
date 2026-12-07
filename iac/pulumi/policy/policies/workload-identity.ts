import type { ResourceValidationPolicy } from "@pulumi/policy";
import { T, asRecord, ofType } from "./util.js";

/**
 * Agent Substrate on GKE requires Workload Identity Federation (OVERVIEW section 4).
 * EKS: no ADR requires the Pod Identity agent add-on, so nothing is enforced there (see README).
 */
export const workloadIdentity: ResourceValidationPolicy = {
  name: "workload-identity",
  description: "GKE clusters must enable Workload Identity (workloadIdentityConfig.workloadPool).",
  enforcementLevel: "mandatory",
  validateResource: ofType(T.gkeCluster, (cluster, _args, report) => {
    const pool = asRecord(cluster["workloadIdentityConfig"])?.["workloadPool"];
    if (typeof pool !== "string" || pool === "") {
      report(
        "GKE cluster must set workloadIdentityConfig.workloadPool (Workload Identity Federation).",
      );
    }
  }),
};
