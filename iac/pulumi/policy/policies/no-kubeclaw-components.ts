import type { ResourceValidationPolicy } from "@pulumi/policy";
import { asRecord, type Props } from "./util.js";

/**
 * OVERVIEW section 2: the IaC never installs OCE, Agent Substrate, Agentgateway, OTel, OpenClaw or any
 * KubeClaw chart, and never enables a cloud's managed Agent Substrate / Agent Gateway.
 */
export const FORBIDDEN_NAMESPACES = [
  "oce-system",
  "ate-system",
  "kubeclaw-workers",
  "kubeclaw-model-gateway",
  "otel-system",
];

const FORBIDDEN_NAME =
  /(^|-)(oce|otel|opentelemetry|openclaw|kubeclaw|agentgateway|atelet|ateworker)(-|$)|(^|-)agent-(substrate|gateway)(-|$)|(^|-)ate-system(-|$)/;

function normalize(v: unknown): string {
  return typeof v === "string"
    ? v
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter(Boolean)
        .join("-")
    : "";
}

/** Names the IaC baseline owns by contract (HANDOFF-CONTRACT sections 2 and 6, node-prep, namespaces). */
export const IAC_OWNED_NAMES = [
  "kubeclaw-iac-system",
  "kubeclaw-node-prep",
  "kubeclaw-objectstore-credentials",
  "kubeclaw-objectstore-ca",
];

function forbidden(v: unknown): boolean {
  if (typeof v !== "string") return false;
  if (IAC_OWNED_NAMES.includes(v)) return false;
  return FORBIDDEN_NAMESPACES.includes(v) || FORBIDDEN_NAME.test(normalize(v));
}

/** Object.entries that skips values unknown at preview (reading them throws in the analyzer). */
function safeEntries(o: Props): [string, unknown][] {
  const out: [string, unknown][] = [];
  for (const k of Object.keys(o)) {
    try {
      out.push([k, o[k]]);
    } catch {
      // unknown at preview
    }
  }
  return out;
}

function hasManagedKey(o: unknown, depth = 0): string | undefined {
  if (depth > 6 || o === null || typeof o !== "object") return undefined;
  for (const [k, v] of safeEntries(o as Props)) {
    if (/substrate|agent_?gateway/i.test(k)) return k;
    const hit = hasManagedKey(v, depth + 1);
    if (hit) return hit;
  }
  return undefined;
}

export const noKubeclawComponents: ResourceValidationPolicy = {
  name: "no-kubeclaw-components",
  description:
    "The IaC must not install KubeClaw-owned components or enable cloud-managed Agent Substrate / Agent Gateway.",
  enforcementLevel: "mandatory",
  validateResource: (args, report) => {
    const props = args.props as Props;
    if (args.type.startsWith("kubernetes:")) {
      const md = asRecord(props["metadata"]);
      const candidates: unknown[] = [
        props["chart"],
        props["name"],
        props["namespace"],
        props["releaseName"],
        props["file"],
        md?.["name"],
        md?.["namespace"],
        asRecord(props["repositoryOpts"])?.["repo"],
      ];
      const bad = candidates.find(forbidden);
      if (bad !== undefined) {
        report(
          `Kubernetes resource "${args.name}" (${args.type}) references KubeClaw-owned component "${String(bad)}". The kubeclaw CLI installs these, not the IaC.`,
        );
      }
    }
    if (args.type.startsWith("gcp:container/")) {
      const key = hasManagedKey(props);
      if (key) {
        report(
          `GKE resource "${args.name}" sets "${key}": cloud-managed Agent Substrate / Agent Gateway add-ons are not allowed (KubeClaw pins its own versions).`,
        );
      }
    }
  },
};
