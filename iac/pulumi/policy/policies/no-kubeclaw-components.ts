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

/** Pattern check with no allowlist: chart, release, file and repo values never get the IaC-owned exemption. */
function forbiddenAny(v: unknown): boolean {
  if (typeof v !== "string") return false;
  return FORBIDDEN_NAMESPACES.includes(v) || FORBIDDEN_NAME.test(normalize(v));
}

/** Resource names and namespaces: the IaC-owned names are exempt (they are our own contract objects). */
function forbiddenName(v: unknown): boolean {
  if (typeof v === "string" && IAC_OWNED_NAMES.includes(v)) return false;
  return forbiddenAny(v);
}

const UNKNOWN = Symbol("unknown at preview");

/** Reads o[k]; returns UNKNOWN when the analyzer cannot know the value yet (access throws). */
function read(o: Props | undefined, k: string): unknown {
  if (o === undefined) return undefined;
  try {
    return o[k];
  } catch {
    return UNKNOWN;
  }
}

/** Fields that identify what a Kubernetes resource installs. `strict` fields skip the owned-name allowlist. */
function k8sFields(props: Props): { path: string; value: unknown; strict: boolean }[] {
  const rawMd = read(props, "metadata");
  const md = rawMd === UNKNOWN ? undefined : asRecord(rawMd);
  const rawRepo = read(props, "repositoryOpts");
  const repoOpts = rawRepo === UNKNOWN ? undefined : asRecord(rawRepo);
  return [
    { path: "chart", value: read(props, "chart"), strict: true },
    { path: "releaseName", value: read(props, "releaseName"), strict: true },
    { path: "file", value: read(props, "file"), strict: true },
    { path: "repositoryOpts.repo", value: read(repoOpts, "repo"), strict: true },
    { path: "name", value: read(props, "name"), strict: false },
    { path: "namespace", value: read(props, "namespace"), strict: false },
    { path: "metadata.name", value: rawMd === UNKNOWN ? UNKNOWN : read(md, "name"), strict: false },
    {
      path: "metadata.namespace",
      value: rawMd === UNKNOWN ? UNKNOWN : read(md, "namespace"),
      strict: false,
    },
  ];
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
      const bad = k8sFields(props).find((f) =>
        f.strict ? forbiddenAny(f.value) : forbiddenName(f.value),
      );
      if (bad !== undefined) {
        report(
          `Kubernetes resource "${args.name}" (${args.type}) references KubeClaw-owned component "${String(bad.value)}". The kubeclaw CLI installs these, not the IaC.`,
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

/**
 * Advisory companion: values unknown at preview cannot be checked by the mandatory policy above, so say so
 * instead of skipping silently. Advisory violations never fail a preview or update.
 */
export const noKubeclawComponentsUnknown: ResourceValidationPolicy = {
  name: "no-kubeclaw-components-unknown",
  description:
    "Notes Kubernetes resource fields that are unknown at preview, so the no-kubeclaw-components check could not run on them.",
  enforcementLevel: "advisory",
  validateResource: (args, report) => {
    if (!args.type.startsWith("kubernetes:")) return;
    const unknown = k8sFields(args.props as Props)
      .filter((f) => f.value === UNKNOWN)
      .map((f) => f.path);
    if (unknown.length > 0) {
      report(
        `Kubernetes resource "${args.name}" (${args.type}) has ${unknown.join(", ")} unknown at preview; no-kubeclaw-components could not check ${unknown.length === 1 ? "it" : "them"} until apply.`,
      );
    }
  },
};
