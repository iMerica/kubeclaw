import type { StackValidationPolicy } from "@pulumi/policy";
import { T, asRecord, parseMinor } from "./util.js";

/** Label that acknowledges the unsupported expert override (ADR-IAC-005 item 3). */
export const BETA_CERT_APIS_LABEL = "kubeclaw-beta-cert-apis";

/**
 * Preflight rule 1 (OVERVIEW section 3, ADR-IAC-005): K8s >= 1.34 with PodCertificateRequest and
 * ClusterTrustBundle served. 1.37+ is the target. GKE 1.34 to 1.36 needs the beta APIs enabled, which
 * a policy cannot observe, so it requires the explicit acknowledgement label on the cluster.
 * EKS below 1.37 is denied. The GKE Extended channel is unsupported by Agent Substrate.
 */
function safeGet<T>(f: () => T): T | undefined {
  try {
    return f();
  } catch {
    return undefined;
  }
}

export const k8sVersionFloor: StackValidationPolicy = {
  name: "k8s-version-floor",
  description:
    "Kubernetes minor must be >= 1.34 (1.37 target). EKS needs 1.37. GKE 1.34-1.36 needs the beta cert APIs acknowledged. No GKE Extended channel.",
  enforcementLevel: "mandatory",
  validateStack: (args, report) => {
    const gke = args.resources.filter((r) => r.type === T.gkeCluster);
    const gkePools = args.resources.filter((r) => r.type === T.gkeNodePool);
    for (const c of gke) {
      const p = c.props as Record<string, unknown>;
      const channel = asRecord(p["releaseChannel"])?.["channel"];
      if (typeof channel === "string" && channel.toUpperCase() === "EXTENDED") {
        report(
          `GKE cluster "${c.name}": the EXTENDED release channel is unsupported by Agent Substrate (use RAPID or REGULAR).`,
        );
      }
      const labels = asRecord(p["resourceLabels"]);
      const acked = labels?.[BETA_CERT_APIS_LABEL] === "enabled";
      for (const [field, v] of [
        ["minMasterVersion", p["minMasterVersion"]],
        // Computed (unknown at preview) when not set as an input: reading it throws, so skip it then.
        ["nodeVersion", safeGet(() => p["nodeVersion"])],
      ] as const) {
        const mv = parseMinor(v);
        if (!mv) continue;
        if (mv[0] < 1 || (mv[0] === 1 && mv[1] < 34)) {
          report(`GKE cluster "${c.name}": ${field} ${String(v)} is below the 1.34 floor.`);
        } else if (mv[0] === 1 && mv[1] < 37 && !acked) {
          report(
            `GKE cluster "${c.name}": ${field} ${String(v)} is below 1.37. 1.34-1.36 needs the beta certificates.k8s.io APIs enabled; set resourceLabels["${BETA_CERT_APIS_LABEL}"]="enabled" to acknowledge (unsupported override).`,
          );
        }
      }
    }
    for (const np of gkePools) {
      const mv = parseMinor((np.props as Record<string, unknown>)["version"]);
      if (mv && (mv[0] < 1 || (mv[0] === 1 && mv[1] < 34))) {
        report(`GKE node pool "${np.name}": version is below the 1.34 floor.`);
      } else if (
        mv &&
        mv[0] === 1 &&
        mv[1] < 37 &&
        !gke.some((c) => asRecord(c.props["resourceLabels"])?.[BETA_CERT_APIS_LABEL] === "enabled")
      ) {
        report(
          `GKE node pool "${np.name}": version is below 1.37 and the cluster does not acknowledge the beta cert APIs override.`,
        );
      }
    }
    for (const c of args.resources.filter((r) => r.type === T.eksCluster)) {
      const v = (c.props as Record<string, unknown>)["version"];
      const mv = parseMinor(v);
      if (mv && (mv[0] < 1 || (mv[0] === 1 && mv[1] < 37))) {
        report(
          `EKS cluster "${c.name}": version ${String(v)} is below 1.37 (EKS cannot enable the beta cert APIs).`,
        );
      }
    }
    for (const c of args.resources.filter((r) => r.type === T.aksCluster)) {
      const v = safeGet(() => (c.props as Record<string, unknown>)["kubernetesVersion"]);
      const mv = parseMinor(v);
      if (mv && (mv[0] < 1 || (mv[0] === 1 && mv[1] < 37))) {
        report(
          `AKS cluster "${c.name}": kubernetesVersion ${String(v)} is below 1.37 (the beta cert APIs cannot be enabled on AKS).`,
        );
      }
    }
    for (const np of args.resources.filter((r) => r.type === T.aksAgentPool)) {
      const v = safeGet(() => (np.props as Record<string, unknown>)["orchestratorVersion"]);
      const mv = parseMinor(v);
      if (mv && (mv[0] < 1 || (mv[0] === 1 && mv[1] < 37))) {
        report(`AKS node pool "${np.name}": orchestratorVersion ${String(v)} is below 1.37.`);
      }
    }
  },
};
