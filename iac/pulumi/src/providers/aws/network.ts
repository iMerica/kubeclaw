/**
 * AWS network for an EKS cluster (ADR-IAC-004: VPC CNI, strict network policy, prefix delegation).
 *
 * Creates: a VPC, one private subnet per AZ (nodes AND pods, since VPC CNI gives pods VPC IPs),
 * one small public subnet per AZ (NAT and load balancers), an internet gateway, NAT gateways
 * (single for `small`, one per AZ for `medium`/`large`) and route tables. Raw `aws.ec2` is used so
 * resource shapes are explicit and mockable. Nodes are private; egress goes through NAT.
 *
 * AZ count: 1 for `small`, 3 for `medium` and `large` (matches the GKE zonal/regional topology).
 *
 * IP planning (VPC CNI with prefix delegation, the default here), worst case = `large` + spot pool:
 *   max nodes           = system 3 + workers 20 + workers-spot 20 = 43
 *   max pods per node   = 110 (EKS recommended cap with prefix delegation)
 *   prefixes per node   = ceil(110 / 16) = 7, plus 1 warm prefix (WARM_PREFIX_TARGET=1) = 8 x /28
 *   IPs per node        = 8 x 16 = 128 pod IPs + 2 ENI primary IPs + 1 node IP = 131
 *   worst case total    = 43 x 131 = 5633 IPs
 *   private subnet /19  = 8192 - 5 reserved = 8187 usable per AZ
 *     -> even if the autoscaler packs every node into ONE AZ, 5633 < 8187 (1.45x headroom).
 *     Surge upgrades add <= 1 node per pool; /28 prefixes need contiguous space, so the extra
 *     headroom also absorbs fragmentation.
 * Without prefix delegation each pod would burn one secondary IP (110 x 43 = 4730 + ENI/warm slack)
 * and fragmentation risk is higher; prefix delegation is therefore the default (config key in 4.2).
 * See `ipsPerNode` / `worstCaseIps` below; unit tests assert these numbers.
 *
 * Subnet carve-up of the default 10.0.0.0/16 (VPC CIDR must be a /16):
 *   private: 10.0.0.0/19, 10.0.32.0/19, 10.0.64.0/19     (one per AZ used)
 *   public:  10.0.200.0/24, 10.0.201.0/24, 10.0.202.0/24 (one per AZ used)
 */
import * as aws from "@pulumi/aws";
import * as pulumi from "@pulumi/pulumi";
import type { SizeName } from "../../types.js";

export const DEFAULT_VPC_CIDR = "10.0.0.0/16";
export const DEFAULT_MAX_PODS_PER_NODE = 110;
/** IPs in one VPC CNI prefix (/28). */
export const PREFIX_IPS = 16;
/** Prefixes kept warm per node (WARM_PREFIX_TARGET). */
export const WARM_PREFIXES = 1;
/** ENI primary IPs + node IP budgeted per node on top of pod prefixes. */
export const NODE_OVERHEAD_IPS = 3;
/** AWS reserves 5 addresses per subnet. */
export const AWS_RESERVED_PER_SUBNET = 5;
export const PRIVATE_SUBNET_PREFIX = 19;
export const PUBLIC_SUBNET_PREFIX = 24;

export function azCountForSize(size: SizeName): number {
  return size === "small" ? 1 : 3;
}

export function natCountForSize(size: SizeName): number {
  return size === "small" ? 1 : 3;
}

/** Parses "a.b.c.d/n". Throws on invalid input. */
export function parseCidr(cidr: string): { octets: number[]; len: number } {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(cidr);
  if (!m) throw new Error(`invalid CIDR '${cidr}'`);
  const octets = m.slice(1, 5).map(Number);
  const len = Number(m[5]);
  if (octets.some((o) => o > 255) || len > 32) throw new Error(`invalid CIDR '${cidr}'`);
  return { octets, len };
}

export function cidrSize(cidr: string): number {
  return 2 ** (32 - parseCidr(cidr).len);
}

/** Usable IPs in a subnet (AWS reserves 5). */
export function usableIps(cidr: string): number {
  return cidrSize(cidr) - AWS_RESERVED_PER_SUBNET;
}

/** IPs budgeted per node with prefix delegation: (ceil(maxPods/16) + warm) x 16 + overhead. */
export function ipsPerNode(maxPodsPerNode = DEFAULT_MAX_PODS_PER_NODE): number {
  if (!Number.isInteger(maxPodsPerNode) || maxPodsPerNode < 1 || maxPodsPerNode > 250) {
    throw new Error(`maxPodsPerNode must be an integer in 1..250 (got ${maxPodsPerNode})`);
  }
  const prefixes = Math.ceil(maxPodsPerNode / PREFIX_IPS) + WARM_PREFIXES;
  return prefixes * PREFIX_IPS + NODE_OVERHEAD_IPS;
}

/** Worst-case IPs consumed by `maxNodes` nodes. */
export function worstCaseIps(maxNodes: number, maxPodsPerNode = DEFAULT_MAX_PODS_PER_NODE): number {
  return maxNodes * ipsPerNode(maxPodsPerNode);
}

/** Private (node+pod) subnet CIDRs for the first `count` AZs of a /16 VPC. */
export function privateSubnetCidrs(vpcCidr: string, count: number): string[] {
  const { octets, len } = parseCidr(vpcCidr);
  if (len !== 16) throw new Error("vpcCidr must be a /16");
  return Array.from(
    { length: count },
    (_, i) => `${octets[0]}.${octets[1]}.${32 * i}.0/${PRIVATE_SUBNET_PREFIX}`,
  );
}

/** Public (NAT/LB) subnet CIDRs for the first `count` AZs of a /16 VPC. */
export function publicSubnetCidrs(vpcCidr: string, count: number): string[] {
  const { octets, len } = parseCidr(vpcCidr);
  if (len !== 16) throw new Error("vpcCidr must be a /16");
  return Array.from(
    { length: count },
    (_, i) => `${octets[0]}.${octets[1]}.${200 + i}.0/${PUBLIC_SUBNET_PREFIX}`,
  );
}

export interface AwsNetworkArgs {
  size: SizeName;
  /** AZ names to use (e.g. from getAvailabilityZones). Must hold at least azCountForSize(size). */
  azs: string[];
  /** Cluster name; used for the `kubernetes.io/cluster/<name>` tag. */
  clusterName: string;
  vpcCidr?: string;
  tags?: Record<string, string>;
}

export class AwsNetwork extends pulumi.ComponentResource {
  public readonly vpc: aws.ec2.Vpc;
  public readonly privateSubnets: aws.ec2.Subnet[];
  public readonly publicSubnets: aws.ec2.Subnet[];
  public readonly internetGateway: aws.ec2.InternetGateway;
  public readonly natGateways: aws.ec2.NatGateway[];
  public readonly azs: string[];
  public readonly vpcCidr: string;
  public readonly maxPodsPerNode = DEFAULT_MAX_PODS_PER_NODE;
  /** Always true: nodes never get public IPs. */
  public readonly privateNodes = true;

  constructor(name: string, args: AwsNetworkArgs, opts?: pulumi.ComponentResourceOptions) {
    super("kubeclaw:aws:Network", name, {}, opts);
    const child = { parent: this };

    const azCount = azCountForSize(args.size);
    const natCount = natCountForSize(args.size);
    if (args.azs.length < azCount) {
      throw new Error(`size '${args.size}' needs ${azCount} AZ(s), got ${args.azs.length}`);
    }
    this.azs = args.azs.slice(0, azCount);
    this.vpcCidr = args.vpcCidr ?? DEFAULT_VPC_CIDR;
    const privCidrs = privateSubnetCidrs(this.vpcCidr, azCount);
    const pubCidrs = publicSubnetCidrs(this.vpcCidr, azCount);
    const baseTags = { ...args.tags, "kubeclaw.ai/managed-by": "kubeclaw-iac" };
    const clusterTag = { [`kubernetes.io/cluster/${args.clusterName}`]: "shared" };

    this.vpc = new aws.ec2.Vpc(
      `${name}-vpc`,
      {
        cidrBlock: this.vpcCidr,
        enableDnsHostnames: true,
        enableDnsSupport: true,
        tags: { ...baseTags, Name: `${name}-vpc` },
      },
      child,
    );

    this.internetGateway = new aws.ec2.InternetGateway(
      `${name}-igw`,
      { vpcId: this.vpc.id, tags: { ...baseTags, Name: `${name}-igw` } },
      child,
    );

    this.publicSubnets = this.azs.map(
      (az, i) =>
        new aws.ec2.Subnet(
          `${name}-public-${i}`,
          {
            vpcId: this.vpc.id,
            cidrBlock: pubCidrs[i],
            availabilityZone: az,
            mapPublicIpOnLaunch: false,
            tags: {
              ...baseTags,
              ...clusterTag,
              Name: `${name}-public-${az}`,
              "kubernetes.io/role/elb": "1",
            },
          },
          child,
        ),
    );

    this.privateSubnets = this.azs.map(
      (az, i) =>
        new aws.ec2.Subnet(
          `${name}-private-${i}`,
          {
            vpcId: this.vpc.id,
            cidrBlock: privCidrs[i],
            availabilityZone: az,
            mapPublicIpOnLaunch: false,
            tags: {
              ...baseTags,
              ...clusterTag,
              Name: `${name}-private-${az}`,
              "kubernetes.io/role/internal-elb": "1",
            },
          },
          child,
        ),
    );

    const publicRt = new aws.ec2.RouteTable(
      `${name}-public-rt`,
      {
        vpcId: this.vpc.id,
        routes: [{ cidrBlock: "0.0.0.0/0", gatewayId: this.internetGateway.id }],
        tags: { ...baseTags, Name: `${name}-public-rt` },
      },
      child,
    );
    this.publicSubnets.forEach((s, i) => {
      new aws.ec2.RouteTableAssociation(
        `${name}-public-rta-${i}`,
        { subnetId: s.id, routeTableId: publicRt.id },
        child,
      );
    });

    const pubSubnet = (i: number): aws.ec2.Subnet => {
      const sn = this.publicSubnets[i];
      if (!sn) throw new Error(`missing public subnet ${i}`);
      return sn;
    };
    // NAT: one gateway for small, one per AZ otherwise. NAT i lives in public subnet i.
    this.natGateways = Array.from({ length: natCount }, (_, i) => {
      const eip = new aws.ec2.Eip(
        `${name}-nat-eip-${i}`,
        { domain: "vpc", tags: { ...baseTags, Name: `${name}-nat-eip-${i}` } },
        { ...child, dependsOn: [this.internetGateway] },
      );
      return new aws.ec2.NatGateway(
        `${name}-nat-${i}`,
        {
          allocationId: eip.id,
          subnetId: pubSubnet(i).id,
          tags: { ...baseTags, Name: `${name}-nat-${i}` },
        },
        { ...child, dependsOn: [this.internetGateway] },
      );
    });

    // Private route tables: one per AZ, pointing at its own NAT (or the single NAT).
    this.privateSubnets.forEach((s, i) => {
      const nat = this.natGateways[natCount === 1 ? 0 : i];
      if (!nat) throw new Error(`missing NAT gateway for AZ index ${i}`);
      const rt = new aws.ec2.RouteTable(
        `${name}-private-rt-${i}`,
        {
          vpcId: this.vpc.id,
          routes: [{ cidrBlock: "0.0.0.0/0", natGatewayId: nat.id }],
          tags: { ...baseTags, Name: `${name}-private-rt-${i}` },
        },
        child,
      );
      new aws.ec2.RouteTableAssociation(
        `${name}-private-rta-${i}`,
        { subnetId: s.id, routeTableId: rt.id },
        child,
      );
    });

    this.registerOutputs({
      vpcId: this.vpc.id,
      privateSubnetIds: this.privateSubnets.map((s) => s.id),
      publicSubnetIds: this.publicSubnets.map((s) => s.id),
    });
  }
}
