import type {
  PolicyResource,
  ResourceValidationPolicy,
  StackValidationPolicy,
} from "@pulumi/policy";
import { T, asRecord, ofType, type Props } from "./util.js";

/** Preflight rule 2: NetworkPolicy must be enforced. GKE: Dataplane V2. */
export const gkeEnforcingCni: ResourceValidationPolicy = {
  name: "enforcing-cni-gke",
  description:
    "GKE clusters must use Dataplane V2 (datapathProvider ADVANCED_DATAPATH) so NetworkPolicy is enforced.",
  enforcementLevel: "mandatory",
  validateResource: ofType(T.gkeCluster, (cluster, _args, report) => {
    if (cluster["datapathProvider"] !== "ADVANCED_DATAPATH") {
      report('GKE cluster must set datapathProvider to "ADVANCED_DATAPATH" (Dataplane V2).');
    }
  }),
};

function parseConfig(v: unknown): Props | undefined {
  if (typeof v === "string") {
    try {
      return asRecord(JSON.parse(v));
    } catch {
      return undefined;
    }
  }
  return asRecord(v);
}

function isTrue(v: unknown): boolean {
  return v === true || (typeof v === "string" && v.toLowerCase() === "true");
}

function vpcCniStrict(r: PolicyResource): boolean {
  const p = r.props as Props;
  if (p["addonName"] !== "vpc-cni") return false;
  const cfg = parseConfig(p["configurationValues"]);
  if (!cfg || !isTrue(cfg["enableNetworkPolicy"])) return false;
  return asRecord(cfg["env"])?.["NETWORK_POLICY_ENFORCING_MODE"] === "strict";
}

function ciliumRelease(r: PolicyResource): boolean {
  if (!r.type.startsWith("kubernetes:helm.sh/")) return false;
  const p = r.props as Props;
  return (
    p["chart"] === "cilium" || (typeof p["chart"] === "string" && p["chart"].endsWith("/cilium"))
  );
}

/**
 * Preflight rule 2 on EKS (ADR-IAC-004): VPC CNI add-on with enableNetworkPolicy "true" and strict
 * enforcing mode, or a Cilium release (the documented fallback).
 */
export const eksEnforcingCni: StackValidationPolicy = {
  name: "enforcing-cni-eks",
  description:
    "EKS clusters need an enforcing CNI per ADR-IAC-004: vpc-cni add-on with enableNetworkPolicy and strict mode, or Cilium.",
  enforcementLevel: "mandatory",
  validateStack: (args, report) => {
    const clusters = args.resources.filter((r) => r.type === T.eksCluster);
    if (clusters.length === 0) return;
    const ok = args.resources.some(
      (r) => (r.type === T.eksAddon && vpcCniStrict(r)) || ciliumRelease(r),
    );
    if (!ok) {
      report(
        'EKS needs an enforcing CNI: aws.eks.Addon "vpc-cni" with configurationValues {"enableNetworkPolicy":"true","env":{"NETWORK_POLICY_ENFORCING_MODE":"strict"}}, or a Cilium Helm release.',
      );
    }
  },
};
