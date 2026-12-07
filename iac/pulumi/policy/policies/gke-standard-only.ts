import type { ResourceValidationPolicy } from "@pulumi/policy";
import { T, ofType } from "./util.js";

/** Preflight rule 4 (OVERVIEW section 3): privileged pods needed, so no GKE Autopilot. */
export const gkeStandardOnly: ResourceValidationPolicy = {
  name: "gke-standard-only",
  description:
    "GKE clusters must be Standard. Autopilot forbids the privileged pods atelet and ateworker-gvisor need.",
  enforcementLevel: "mandatory",
  validateResource: ofType(T.gkeCluster, (cluster, _args, report) => {
    if (cluster["enableAutopilot"]) {
      report(
        "GKE Autopilot is not allowed: set enableAutopilot to false (Standard cluster required).",
      );
    }
  }),
};
