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
 * no Azure Policy add-on or Deployment Safeguards, no public API server without an authorized IP list.
 */
export const aksPlatform: ResourceValidationPolicy = {
  name: "aks-platform",
  description:
    "AKS must be Standard (not Automatic), use Azure CNI with the Cilium dataplane and policy, enable Workload Identity and OIDC, avoid Azure Policy add-ons and keep the public API server restricted.",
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
    const access = asRecord(c["apiServerAccessProfile"]);
    if (!enabled(access?.["enablePrivateCluster"])) {
      const ranges = access?.["authorizedIPRanges"];
      if (Array.isArray(ranges)) {
        if (ranges.length === 0) {
          report(`AKS cluster "${name}": public API server needs authorizedIPRanges.`);
        }
        if (ranges.includes("0.0.0.0/0")) {
          report(`AKS cluster "${name}": authorizedIPRanges must not contain 0.0.0.0/0.`);
        }
      } else if (ranges === undefined) {
        report(
          `AKS cluster "${name}": public API server needs authorizedIPRanges (or enablePrivateCluster).`,
        );
      }
      // A non-array value is an Output unknown at preview (it carries the NAT IP): cannot be checked here.
    }
  }),
};
