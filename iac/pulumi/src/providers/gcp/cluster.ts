/**
 * GKE Standard control plane (Phase 3.2).
 *
 * Preflight facts satisfied here (OVERVIEW sections 3 and 4):
 *  - Standard mode only (`enableAutopilot` is never set): atelet and ateworker-gvisor need privileged pods.
 *  - Dataplane V2 (`ADVANCED_DATAPATH`): NetworkPolicy is enforced.
 *  - Workload Identity: `<project>.svc.id.goog`.
 *  - K8s 1.37 on the Rapid channel (ADR-IAC-005). Below 1.37 (expert override) the two beta certificate
 *    APIs are enabled and the cluster carries the acknowledgement label the `k8s-version-floor` policy needs.
 *
 * Deliberately NOT set: GKE-managed Agent Substrate, Agent Gateway, GKE Sandbox (KubeClaw pins its own).
 * Node pools are created in Phase 3.3; the default pool is removed.
 */
import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";
import { topologyForSize } from "../../sizes.js";
import type { ClusterSpec } from "../../types.js";
import type { GcpNetwork } from "./network.js";

/** Label the `k8s-version-floor` policy accepts as the beta-cert-APIs acknowledgement. */
export const BETA_CERT_APIS_LABEL = "kubeclaw-beta-cert-apis";
/** Beta APIs KubeClaw preflight needs on K8s 1.34 to 1.36 (served GA from 1.37). */
export const BETA_CERT_APIS = [
  "certificates.k8s.io/v1beta1/podcertificaterequests",
  "certificates.k8s.io/v1beta1/clustertrustbundles",
] as const;
export const DEFAULT_MAINTENANCE_START = "03:00";

export interface GkeClusterArgs {
  spec: ClusterSpec;
  network: GcpNetwork;
  /** Optional GCP project; defaults to the provider's project. */
  project?: string;
  /** Default: on for medium/large, off for small. */
  deletionProtection?: boolean;
  /** Daily maintenance window start (UTC, "HH:MM"). */
  maintenanceStartTime?: string;
}

export function k8sMinor(version: string): number {
  const m = /^1\.(\d+)/.exec(version);
  if (!m) throw new Error(`invalid k8sVersion '${version}'`);
  return Number(m[1]);
}

export function defaultDeletionProtection(size: ClusterSpec["size"]): boolean {
  return size !== "small";
}

/** Zonal for small (one zone), regional for medium/large. */
export function clusterLocation(spec: ClusterSpec): { location: string; nodeLocations?: string[] } {
  if (topologyForSize(spec.size) === "regional") {
    return {
      location: spec.region,
      nodeLocations: spec.zones.length ? spec.zones : undefined,
    };
  }
  return { location: spec.zones[0] ?? `${spec.region}-a` };
}

export class GkeCluster extends pulumi.ComponentResource {
  public readonly cluster: gcp.container.Cluster;
  public readonly workloadPool: pulumi.Output<string>;

  constructor(name: string, args: GkeClusterArgs, opts?: pulumi.ComponentResourceOptions) {
    super("kubeclaw:gcp:GkeCluster", name, {}, opts);
    const { spec, network } = args;
    const minor = k8sMinor(spec.k8sVersion);
    const needsBetaApis = minor < 37;
    const project = args.project ?? gcp.config.project;
    if (!project)
      throw new Error("GCP project is required (gcp.project or the gcp:project config)");
    this.workloadPool = pulumi.output(`${project}.svc.id.goog`);
    const cp = network.controlPlane;
    const { location, nodeLocations } = clusterLocation(spec);

    this.cluster = new gcp.container.Cluster(
      name,
      {
        name: spec.stack,
        project: args.project,
        location,
        nodeLocations,
        // Standard mode: enableAutopilot is intentionally never set.
        minMasterVersion: spec.k8sVersion,
        // Pinned so the k8s-version-floor policy can read it at preview time.
        nodeVersion: spec.k8sVersion,
        // Extended is unsupported by Agent Substrate. Stable tops out at 1.36, so 1.37 needs Rapid.
        releaseChannel: { channel: minor >= 37 ? "RAPID" : "REGULAR" },
        ...(needsBetaApis ? { enableK8sBetaApis: { enabledApis: [...BETA_CERT_APIS] } } : {}),
        datapathProvider: "ADVANCED_DATAPATH",
        networkingMode: "VPC_NATIVE",
        network: network.network.id,
        subnetwork: network.subnetwork.id,
        ipAllocationPolicy: {
          clusterSecondaryRangeName: network.podRangeName,
          servicesSecondaryRangeName: network.serviceRangeName,
        },
        privateClusterConfig: {
          enablePrivateNodes: network.privateNodes,
          enablePrivateEndpoint: cp.mode === "private",
          masterIpv4CidrBlock: cp.masterCidr,
        },
        masterAuthorizedNetworksConfig: {
          cidrBlocks: cp.authorizedNetworks.map((n) => ({
            displayName: n.name,
            cidrBlock: n.cidr,
          })),
        },
        workloadIdentityConfig: { workloadPool: `${project}.svc.id.goog` },
        enableShieldedNodes: true,
        removeDefaultNodePool: true,
        initialNodeCount: 1,
        deletionProtection: args.deletionProtection ?? defaultDeletionProtection(spec.size),
        maintenancePolicy: {
          dailyMaintenanceWindow: {
            startTime: args.maintenanceStartTime ?? DEFAULT_MAINTENANCE_START,
          },
        },
        loggingConfig: { enableComponents: ["SYSTEM_COMPONENTS"] },
        monitoringConfig: { enableComponents: ["SYSTEM_COMPONENTS"] },
        resourceLabels: {
          ...spec.tags,
          ...(needsBetaApis ? { [BETA_CERT_APIS_LABEL]: "enabled" } : {}),
        },
      },
      { parent: this, dependsOn: [network] },
    );

    this.registerOutputs({ clusterName: this.cluster.name });
  }
}
