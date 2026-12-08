import * as k8s from "@pulumi/kubernetes";
import * as pulumi from "@pulumi/pulumi";
import { KubeclawComponent } from "../components.js";
import { IAC_NAMESPACE } from "./namespaces.js";

export const NODE_PREP_NAMESPACE = IAC_NAMESPACE;
export const NODE_PREP_NAME = "kubeclaw-node-prep";
/** Transient startup taint carried by every node pool; removed once proxy_arp is verified. */
export const STARTUP_TAINT_KEY = "startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep";
export const STARTUP_TAINT = `${STARTUP_TAINT_KEY}=pending:NoSchedule`;
export const PROXY_ARP_ANNOTATION = "kubeclaw.ai/proxy-arp";
export const PROXY_ARP_PATH = "/proc/sys/net/ipv4/conf/all/proxy_arp";
export const REASSERT_INTERVAL_SECONDS = 30;

/**
 * Pinned by digest (index digest of docker.io/alpine/k8s:1.37.0, multi-arch).
 * Chosen because it ships busybox sh + a kubectl matching the 1.37 target, so the
 * script needs no custom image build. Larger than a static binary, but pulled once per node.
 */
export const NODE_PREP_IMAGE =
  "docker.io/alpine/k8s:1.37.0@sha256:b421c2e9419edb98db39b6ab641669f4db7bb2acf354f22450c6b7e7176d1ff4";

/** Shell snippet: write 1 then read it back; exits non-zero when it does not read back as 1. */
export const SET_PROXY_ARP_CMD = `echo 1 > ${PROXY_ARP_PATH} && [ "$(cat ${PROXY_ARP_PATH})" = "1" ]`;

/** Command used by liveness/readiness probes: fails when the sysctl drifts. */
export const CHECK_PROXY_ARP_CMD = `[ "$(cat ${PROXY_ARP_PATH})" = "1" ]`;

/** Idempotent taint removal for this node (no-op when the taint is already gone). */
export const REMOVE_TAINT_CMD = `kubectl taint nodes "$NODE_NAME" ${STARTUP_TAINT_KEY}:NoSchedule- 2>/dev/null || true`;

export const ANNOTATE_CMD = `kubectl annotate node "$NODE_NAME" ${PROXY_ARP_ANNOTATION}=1 --overwrite`;

/** Init container script: set and verify, fail closed. */
export function initScript(): string {
  return `set -eu\n${SET_PROXY_ARP_CMD}\n`;
}

/**
 * Main loop: set + verify, annotate, remove startup taint, then re-assert every
 * ${REASSERT_INTERVAL_SECONDS}s. The taint is only removed after a verified read-back of 1.
 */
export function mainScript(): string {
  return [
    "set -u",
    "while true; do",
    `  if ${SET_PROXY_ARP_CMD}; then`,
    `    ${ANNOTATE_CMD} >/dev/null || true`,
    `    ${REMOVE_TAINT_CMD}`,
    "  else",
    `    echo "proxy_arp did not read back as 1" >&2`,
    "  fi",
    `  sleep ${REASSERT_INTERVAL_SECONDS}`,
    "done",
    "",
  ].join("\n");
}

/** Exec probe that fails when proxy_arp drifts from 1. */
function probe(initialDelaySeconds: number): k8s.types.input.core.v1.Probe {
  return {
    exec: { command: ["sh", "-c", CHECK_PROXY_ARP_CMD] },
    initialDelaySeconds,
    periodSeconds: 15,
    failureThreshold: 3,
  };
}

export interface NodePrepArgs {
  provider?: k8s.Provider;
  /** Shared IaC namespace from Namespaces; created locally when omitted. */
  namespace?: k8s.core.v1.Namespace;
}

/** Cross-cloud guarantee that proxy_arp=1 on every node before sandbox workloads schedule. */
export class NodePrep extends KubeclawComponent {
  public readonly daemonSet: k8s.apps.v1.DaemonSet;

  constructor(name: string, args: NodePrepArgs = {}, opts?: pulumi.ComponentResourceOptions) {
    super("baseline", "NodePrep", name, opts);
    const child = { parent: this, provider: args.provider };
    const labels = { "app.kubernetes.io/name": NODE_PREP_NAME };

    const ns =
      args.namespace ??
      new k8s.core.v1.Namespace(`${name}-ns`, { metadata: { name: NODE_PREP_NAMESPACE } }, child);
    const nsOpts = { ...child, dependsOn: [ns] };

    const sa = new k8s.core.v1.ServiceAccount(
      `${name}-sa`,
      { metadata: { name: NODE_PREP_NAME, namespace: NODE_PREP_NAMESPACE, labels } },
      nsOpts,
    );
    const role = new k8s.rbac.v1.ClusterRole(
      `${name}-role`,
      {
        metadata: { name: NODE_PREP_NAME, labels },
        rules: [{ apiGroups: [""], resources: ["nodes"], verbs: ["get", "patch"] }],
      },
      child,
    );
    const binding = new k8s.rbac.v1.ClusterRoleBinding(
      `${name}-binding`,
      {
        metadata: { name: NODE_PREP_NAME, labels },
        roleRef: {
          apiGroup: "rbac.authorization.k8s.io",
          kind: "ClusterRole",
          name: NODE_PREP_NAME,
        },
        subjects: [
          { kind: "ServiceAccount", name: NODE_PREP_NAME, namespace: NODE_PREP_NAMESPACE },
        ],
      },
      { ...child, dependsOn: [sa, role] },
    );

    this.daemonSet = new k8s.apps.v1.DaemonSet(
      `${name}-ds`,
      {
        metadata: { name: NODE_PREP_NAME, namespace: NODE_PREP_NAMESPACE, labels },
        spec: {
          selector: { matchLabels: labels },
          updateStrategy: { type: "RollingUpdate", rollingUpdate: { maxUnavailable: "100%" } },
          template: {
            metadata: { labels },
            spec: {
              serviceAccountName: NODE_PREP_NAME,
              hostNetwork: true,
              priorityClassName: "system-node-critical",
              tolerations: [{ operator: "Exists" }],
              initContainers: [
                {
                  name: "set-sysctl",
                  image: NODE_PREP_IMAGE,
                  command: ["sh", "-c", initScript()],
                  securityContext: { privileged: true },
                },
              ],
              containers: [
                {
                  name: "node-prep",
                  image: NODE_PREP_IMAGE,
                  command: ["sh", "-c", mainScript()],
                  env: [
                    { name: "NODE_NAME", valueFrom: { fieldRef: { fieldPath: "spec.nodeName" } } },
                  ],
                  securityContext: { privileged: true },
                  resources: { requests: { cpu: "10m", memory: "32Mi" } },
                  livenessProbe: probe(30),
                  readinessProbe: probe(5),
                },
              ],
            },
          },
        },
      },
      { ...nsOpts, dependsOn: [ns, sa, binding] },
    );
    this.registerOutputs({ daemonSet: this.daemonSet.metadata.name });
  }
}
