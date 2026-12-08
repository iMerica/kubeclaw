/**
 * GCP network for a VPC-native GKE Standard cluster (Dataplane V2).
 *
 * Creates: required API enablements, a custom-mode VPC, one regional subnet with secondary ranges
 * (pods, services), Cloud Router + Cloud NAT, and only the firewall rules GKE needs beyond its own
 * auto-created ones. Nodes are private (no external IPs); egress goes through Cloud NAT.
 *
 * CIDR sizing (defaults), worst case = `large` with the opt-in spot pool:
 *   max nodes            = system 3 + workers 20 + workers-spot 20 = 43
 *   default max pods/node = 110  -> GKE reserves a /24 (256 IPs) per node
 *   pod range 10.64.0.0/16 = 65536 IPs = 256 node /24 blocks  -> 256 / 43 = ~5.9x headroom
 *     (headroom covers surge upgrades and per-zone autoscaling maxima)
 *   services 10.96.0.0/20  = 4096 ClusterIPs (KubeClaw + Substrate use far fewer than 1000)
 *   node subnet 10.0.0.0/20 = 4096 - 4 reserved = 4092 node IPs vs 43 nodes (surge +<=1 per pool)
 * See `podCapacity` / `maxNodesForPodRange` below; unit tests assert these numbers.
 *
 * Control-plane endpoint trade-off:
 *  - "public-authorized" (default): the endpoint has a public IP but only `authorizedNetworks` may reach
 *    it. Operators and `handoff.sh` can run from a laptop/CI with no VPN. Exposure: the API server is
 *    internet-routable (still authenticated and IP-restricted).
 *  - "private": the endpoint is only reachable inside the VPC (or via peered/VPN/IAP networks). Smallest
 *    attack surface, but the operator must run `pulumi up` follow-ups and kubectl from inside the network.
 * Nodes are private in both modes.
 */
import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";

export const REQUIRED_APIS = [
  "container.googleapis.com",
  "compute.googleapis.com",
  "storage.googleapis.com",
  "iam.googleapis.com",
  "iamcredentials.googleapis.com",
] as const;

export const DEFAULT_NODE_CIDR = "10.0.0.0/20";
export const DEFAULT_POD_CIDR = "10.64.0.0/16";
export const DEFAULT_SERVICE_CIDR = "10.96.0.0/20";
export const DEFAULT_MASTER_CIDR = "172.16.0.0/28";
export const DEFAULT_MAX_PODS_PER_NODE = 110;
/** Network tag applied to GKE nodes; 3.3 attaches it to every pool. */
export const NODE_TAG = "kubeclaw-gke-node";

export interface ControlPlaneAccess {
  mode: "public-authorized" | "private";
  /** CIDRs allowed to reach the endpoint. Required (non-empty) in public-authorized mode. */
  authorizedNetworks: { name: string; cidr: string }[];
  /** /28 for the control plane peering range. */
  masterCidr: string;
}

export interface GcpNetworkArgs {
  region: string;
  /** Optional GCP project; defaults to the provider's project. */
  project?: string;
  nodeCidr?: string;
  podCidr?: string;
  serviceCidr?: string;
  /** GKE max pods per node. Drives the per-node pod block size. */
  maxPodsPerNode?: number;
  controlPlane?: Partial<ControlPlaneAccess>;
  tags?: Record<string, string>;
}

/** Parses "a.b.c.d/n" and returns the prefix length. Throws on invalid input. */
export function prefixLength(cidr: string): number {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(cidr);
  if (!m) throw new Error(`invalid CIDR '${cidr}'`);
  const octets = m.slice(1, 5).map(Number);
  const len = Number(m[5]);
  if (octets.some((o) => o > 255) || len > 32) throw new Error(`invalid CIDR '${cidr}'`);
  return len;
}

/** Number of addresses in a CIDR. */
export function cidrSize(cidr: string): number {
  return 2 ** (32 - prefixLength(cidr));
}

/** Pod IPs GKE reserves per node: the smallest power of two >= 2 x maxPods (GKE rule), min 16. */
export function podIpsPerNode(maxPodsPerNode: number): number {
  if (!Number.isInteger(maxPodsPerNode) || maxPodsPerNode < 8 || maxPodsPerNode > 256) {
    throw new Error(`maxPodsPerNode must be an integer in 8..256 (got ${maxPodsPerNode})`);
  }
  let n = 16;
  while (n < maxPodsPerNode * 2) n *= 2;
  return n;
}

/** Maximum nodes a pod CIDR can serve at the given max pods per node. */
export function maxNodesForPodRange(podCidr: string, maxPodsPerNode: number): number {
  return Math.floor(cidrSize(podCidr) / podIpsPerNode(maxPodsPerNode));
}

/** Usable node IPs in a subnet (GCP reserves 4 per primary range). */
export function usableNodeIps(nodeCidr: string): number {
  return cidrSize(nodeCidr) - 4;
}

export function resolveControlPlane(cp?: Partial<ControlPlaneAccess>): ControlPlaneAccess {
  const r: ControlPlaneAccess = {
    mode: cp?.mode ?? "public-authorized",
    authorizedNetworks: cp?.authorizedNetworks ?? [],
    masterCidr: cp?.masterCidr ?? DEFAULT_MASTER_CIDR,
  };
  if (prefixLength(r.masterCidr) !== 28) throw new Error("controlPlane.masterCidr must be a /28");
  for (const n of r.authorizedNetworks) prefixLength(n.cidr);
  if (r.mode === "public-authorized" && r.authorizedNetworks.length === 0) {
    throw new Error(
      "controlPlane.mode 'public-authorized' needs at least one authorizedNetworks entry " +
        "(0.0.0.0/0 is rejected: use 'private' or list explicit CIDRs)",
    );
  }
  if (r.authorizedNetworks.some((n) => n.cidr === "0.0.0.0/0")) {
    throw new Error("controlPlane.authorizedNetworks must not contain 0.0.0.0/0");
  }
  return r;
}

export class GcpNetwork extends pulumi.ComponentResource {
  public readonly network: gcp.compute.Network;
  public readonly subnetwork: gcp.compute.Subnetwork;
  public readonly router: gcp.compute.Router;
  public readonly nat: gcp.compute.RouterNat;
  public readonly apis: gcp.projects.Service[];
  public readonly podRangeName: string;
  public readonly serviceRangeName: string;
  public readonly maxPodsPerNode: number;
  public readonly controlPlane: ControlPlaneAccess;
  /** Always true: nodes never get external IPs (GKE `enablePrivateNodes`). */
  public readonly privateNodes = true;

  constructor(name: string, args: GcpNetworkArgs, opts?: pulumi.ComponentResourceOptions) {
    super("kubeclaw:gcp:Network", name, {}, opts);
    const child = { parent: this };

    const nodeCidr = args.nodeCidr ?? DEFAULT_NODE_CIDR;
    const podCidr = args.podCidr ?? DEFAULT_POD_CIDR;
    const serviceCidr = args.serviceCidr ?? DEFAULT_SERVICE_CIDR;
    this.maxPodsPerNode = args.maxPodsPerNode ?? DEFAULT_MAX_PODS_PER_NODE;
    this.controlPlane = resolveControlPlane(args.controlPlane);
    this.podRangeName = `${name}-pods`;
    this.serviceRangeName = `${name}-services`;
    maxNodesForPodRange(podCidr, this.maxPodsPerNode); // validates inputs
    prefixLength(nodeCidr);
    prefixLength(serviceCidr);

    this.apis = REQUIRED_APIS.map(
      (api) =>
        new gcp.projects.Service(
          `${name}-api-${api.split(".")[0]}`,
          { service: api, project: args.project, disableOnDestroy: false },
          child,
        ),
    );
    const apiDeps = { ...child, dependsOn: this.apis };

    this.network = new gcp.compute.Network(
      `${name}-vpc`,
      { project: args.project, autoCreateSubnetworks: false, routingMode: "REGIONAL" },
      apiDeps,
    );

    this.subnetwork = new gcp.compute.Subnetwork(
      `${name}-subnet`,
      {
        project: args.project,
        region: args.region,
        network: this.network.id,
        ipCidrRange: nodeCidr,
        privateIpGoogleAccess: true,
        secondaryIpRanges: [
          { rangeName: this.podRangeName, ipCidrRange: podCidr },
          { rangeName: this.serviceRangeName, ipCidrRange: serviceCidr },
        ],
        logConfig: {
          aggregationInterval: "INTERVAL_10_MIN",
          flowSampling: 0.1,
          metadata: "INCLUDE_ALL_METADATA",
        },
      },
      child,
    );

    this.router = new gcp.compute.Router(
      `${name}-router`,
      { project: args.project, region: args.region, network: this.network.id },
      child,
    );

    this.nat = new gcp.compute.RouterNat(
      `${name}-nat`,
      {
        project: args.project,
        region: args.region,
        router: this.router.name,
        natIpAllocateOption: "AUTO_ONLY",
        sourceSubnetworkIpRangesToNat: "ALL_SUBNETWORKS_ALL_IP_RANGES",
        minPortsPerVm: 64,
        enableEndpointIndependentMapping: false,
        logConfig: { enable: true, filter: "ERRORS_ONLY" },
      },
      child,
    );

    // GKE auto-creates the node/pod/master firewall rules it needs. The one gap in private
    // clusters: the control plane must reach webhooks and the kubelet on nodes. Allow only the
    // control-plane range to the ports admission webhooks and metrics-server commonly use.
    new gcp.compute.Firewall(
      `${name}-fw-master-to-nodes`,
      {
        project: args.project,
        network: this.network.name,
        direction: "INGRESS",
        priority: 1000,
        sourceRanges: [this.controlPlane.masterCidr],
        targetTags: [NODE_TAG],
        allows: [{ protocol: "tcp", ports: ["443", "8443", "9443", "10250", "15017"] }],
        description: "GKE control plane to node webhooks and kubelet (private nodes)",
      },
      child,
    );

    this.registerOutputs({
      network: this.network.name,
      subnetwork: this.subnetwork.name,
      podRangeName: this.podRangeName,
      serviceRangeName: this.serviceRangeName,
    });
  }
}
