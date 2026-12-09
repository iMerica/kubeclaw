import type { ResourceValidationPolicy } from "@pulumi/policy";
import { T, asRecord, ofType, type Props } from "./util.js";

/** Add-on profile keys that enable Azure Policy / Deployment Safeguards (6.1 R5: they can deny privileged pods). */
const FORBIDDEN_ADDONS = ["azurepolicy", "azurepolicyaddon"];

function enabled(v: unknown): boolean {
  return v === true || (typeof v === "string" && v.toLowerCase() === "true");
}

/**
 * Preflight rules 2 and 4 on AKS (OVERVIEW section 3, MATRIX-0.3 section 6): Standard tier SKU name (not
 * Automatic), Azure CNI powered by Cilium (NetworkPolicy enforced), Workload Identity plus the OIDC issuer,
 * no Azure Policy add-on or Deployment Safeguards (the API access list is checked by `aks-api-access`).
 */
export const aksPlatform: ResourceValidationPolicy = {
  name: "aks-platform",
  description:
    "AKS must be Standard (not Automatic), use Azure CNI with the Cilium dataplane and policy, enable Workload Identity and OIDC, avoid Azure Policy add-ons.",
  enforcementLevel: "mandatory",
  validateResource: ofType(T.aksCluster, (c: Props, args, report) => {
    const name = args.name;
    const skuName = asRecord(c["sku"])?.["name"];
    if (skuName !== "Base") {
      report(
        `AKS cluster "${name}": sku.name must be "Base" (Standard). AKS Automatic forbids the privileged pods atelet and ateworker-gvisor need.`,
      );
    }
    const net = asRecord(c["networkProfile"]);
    if (
      net?.["networkPlugin"] !== "azure" ||
      net?.["networkPolicy"] !== "cilium" ||
      net?.["networkDataplane"] !== "cilium"
    ) {
      report(
        `AKS cluster "${name}": networkProfile must set networkPlugin "azure", networkDataplane "cilium" and networkPolicy "cilium" (Azure CNI powered by Cilium) so NetworkPolicy is enforced.`,
      );
    }
    if (!enabled(asRecord(c["oidcIssuerProfile"])?.["enabled"])) {
      report(`AKS cluster "${name}": oidcIssuerProfile.enabled must be true.`);
    }
    if (!enabled(asRecord(asRecord(c["securityProfile"])?.["workloadIdentity"])?.["enabled"])) {
      report(`AKS cluster "${name}": securityProfile.workloadIdentity.enabled must be true.`);
    }
    const addons = asRecord(c["addonProfiles"]) ?? {};
    for (const key of Object.keys(addons)) {
      if (
        FORBIDDEN_ADDONS.includes(key.toLowerCase()) &&
        enabled(asRecord(addons[key])?.["enabled"])
      ) {
        report(
          `AKS cluster "${name}": addon "${key}" (Azure Policy) must not be enabled: Deployment Safeguards or org policies can deny privileged pods.`,
        );
      }
    }
  }),
};

/** Reads a value that may be unknown at preview (the analyzer throws on unknown reads). */
function safeGet<T>(f: () => T): T | undefined {
  try {
    return f();
  } catch {
    return undefined;
  }
}

/**
 * A public AKS API server needs an authorized IP list without 0.0.0.0/0 (same stance as gcp and aws). The list
 * includes the NAT egress IP, which is unknown at preview, so the engine cannot evaluate it there; this check then
 * skips (it is a separate policy so the rest of `aks-platform` still runs). The stack config schema and
 * providers/azure/cluster.ts enforce the same rule before any resource is created, and unit tests cover this one.
 */
export const aksApiAccess: ResourceValidationPolicy = {
  name: "aks-api-access",
  description:
    "A public AKS API server must have authorizedIPRanges without 0.0.0.0/0, unless the cluster is private.",
  enforcementLevel: "mandatory",
  validateResource: ofType(T.aksCluster, (c: Props, args, report) => {
    const name = args.name;
    const access = safeGet(() => asRecord(c["apiServerAccessProfile"]));
    if (enabled(safeGet(() => access?.["enablePrivateCluster"]))) return;
    const ranges = safeGet(() => access?.["authorizedIPRanges"]);
    if (!Array.isArray(ranges)) {
      if (
        ranges === undefined &&
        access !== undefined &&
        safeGet(() => "authorizedIPRanges" in access) === false
      ) {
        report(
          `AKS cluster "${name}": public API server needs authorizedIPRanges (or enablePrivateCluster).`,
        );
      }
      return;
    }
    if (ranges.length === 0) {
      report(`AKS cluster "${name}": public API server needs authorizedIPRanges.`);
    }
    if (safeGet(() => ranges.includes("0.0.0.0/0"))) {
      report(`AKS cluster "${name}": authorizedIPRanges must not contain 0.0.0.0/0.`);
    }
  }),
};
