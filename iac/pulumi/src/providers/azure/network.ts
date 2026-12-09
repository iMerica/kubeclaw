/**
 * Azure network for an AKS cluster: resource group, VNet, one node subnet and a NAT gateway.
 *
 * Azure CNI Overlay (Cilium, see cluster.ts) gives pods IPs from an overlay CIDR that is NOT part of the VNet,
 * so the VNet only has to hold nodes. Worst case is large plus the spot pool: 3 + 20 + 20 = 43 nodes (plus
 * surge), far below the 1019 usable addresses of the /22 node subnet. Default CIDRs:
 *   VNet            10.0.0.0/16   (must be a /16)
 *   node subnet     10.0.0.0/22   (first /22 of the VNet)
 *   pod overlay     192.168.0.0/16
 *   service CIDR    172.16.0.0/16 (DNS service IP 172.16.0.10)
 * The three ranges must not overlap each other (checked below).
 *
 * Egress: nodes are private (no node public IPs). Outbound goes through one NAT gateway with one static
 * Standard public IP, attached to the node subnet (AKS outboundType userAssignedNATGateway). The NAT IP is
 * exported because it must be on the API server authorized IP list (cluster.ts adds it).
 * Zones: the NAT gateway and its public IP are regional (no zone pin). A zonal NAT gateway would tie egress for
 * all nodes to one zone; zone-redundant StandardV2 NAT is not used here (not verified in azure-native 3.32).
 */
import * as azure from "@pulumi/azure-native";
import * as pulumi from "@pulumi/pulumi";

export const DEFAULT_VNET_CIDR = "10.0.0.0/16";
export const DEFAULT_POD_CIDR = "192.168.0.0/16";
export const DEFAULT_SERVICE_CIDR = "172.16.0.0/16";
export const NODE_SUBNET_PREFIX = 22;

export function parseCidr(cidr: string): { octets: number[]; len: number } {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(cidr);
  if (!m) throw new Error(`invalid CIDR '${cidr}'`);
  const octets = m.slice(1, 5).map(Number);
  const len = Number(m[5]);
  if (octets.some((o) => o > 255) || len > 32) throw new Error(`invalid CIDR '${cidr}'`);
  return { octets, len };
}

function toRange(cidr: string): [number, number] {
  const { octets, len } = parseCidr(cidr);
  const base = octets.reduce((a, o) => a * 256 + o, 0);
  const size = 2 ** (32 - len);
  const start = Math.floor(base / size) * size;
  return [start, start + size - 1];
}

export function cidrsOverlap(a: string, b: string): boolean {
  const [a0, a1] = toRange(a);
  const [b0, b1] = toRange(b);
  return a0 <= b1 && b0 <= a1;
}

/** First /22 of a /16 VNet. */
export function nodeSubnetCidr(vnetCidr: string): string {
  const { octets, len } = parseCidr(vnetCidr);
  if (len !== 16) throw new Error("vnetCidr must be a /16");
  return `${octets[0]}.${octets[1]}.0.0/${NODE_SUBNET_PREFIX}`;
}

/** Throws when the VNet, pod overlay and service ranges overlap. */
export function assertDisjointRanges(ranges: Record<string, string>): void {
  const names = Object.keys(ranges);
  for (let i = 0; i < names.length; i++) {
    for (let j = i + 1; j < names.length; j++) {
      if (cidrsOverlap(ranges[names[i]!]!, ranges[names[j]!]!)) {
        throw new Error(
          `${names[i]} ${ranges[names[i]!]} overlaps ${names[j]} ${ranges[names[j]!]}: AKS needs disjoint ranges`,
        );
      }
    }
  }
}

export interface AzureNetworkArgs {
  /** Azure region, for example eastus2. */
  location: string;
  /** Resource group name. Default kubeclaw-<stack> (see index.ts). */
  resourceGroupName: string;
  vnetCidr?: string;
  podCidr?: string;
  serviceCidr?: string;
  tags?: Record<string, string>;
}

export class AzureNetwork extends pulumi.ComponentResource {
  public readonly resourceGroup: azure.resources.ResourceGroup;
  public readonly vnet: azure.network.VirtualNetwork;
  public readonly nodeSubnet: azure.network.Subnet;
  public readonly natGateway: azure.network.NatGateway;
  public readonly natPublicIp: azure.network.PublicIPAddress;
  public readonly vnetCidr: string;
  public readonly podCidr: string;
  public readonly serviceCidr: string;
  public readonly nodeSubnetCidr: string;
  /** Static NAT egress IP. Must be on the API server authorized IP list. */
  public readonly natIpAddress: pulumi.Output<string>;

  constructor(name: string, args: AzureNetworkArgs, opts?: pulumi.ComponentResourceOptions) {
    super("kubeclaw:azure:Network", name, {}, opts);
    const child = { parent: this };
    const tags = { ...args.tags, "kubeclaw.ai/managed-by": "kubeclaw-iac" };
    this.vnetCidr = args.vnetCidr ?? DEFAULT_VNET_CIDR;
    this.podCidr = args.podCidr ?? DEFAULT_POD_CIDR;
    this.serviceCidr = args.serviceCidr ?? DEFAULT_SERVICE_CIDR;
    this.nodeSubnetCidr = nodeSubnetCidr(this.vnetCidr);
    assertDisjointRanges({
      vnetCidr: this.vnetCidr,
      podCidr: this.podCidr,
      serviceCidr: this.serviceCidr,
    });

    this.resourceGroup = new azure.resources.ResourceGroup(
      `${name}-rg`,
      { resourceGroupName: args.resourceGroupName, location: args.location, tags },
      child,
    );
    const rg = this.resourceGroup.name;

    this.natPublicIp = new azure.network.PublicIPAddress(
      `${name}-nat-ip`,
      {
        resourceGroupName: rg,
        location: args.location,
        sku: { name: "Standard", tier: "Regional" },
        publicIPAllocationMethod: "Static",
        publicIPAddressVersion: "IPv4",
        tags,
      },
      child,
    );
    this.natIpAddress = this.natPublicIp.ipAddress.apply((ip) => ip ?? "");

    this.natGateway = new azure.network.NatGateway(
      `${name}-nat`,
      {
        resourceGroupName: rg,
        location: args.location,
        sku: { name: "Standard" },
        publicIpAddresses: [{ id: this.natPublicIp.id }],
        idleTimeoutInMinutes: 10,
        tags,
      },
      child,
    );

    this.vnet = new azure.network.VirtualNetwork(
      `${name}-vnet`,
      {
        resourceGroupName: rg,
        location: args.location,
        addressSpace: { addressPrefixes: [this.vnetCidr] },
        tags,
      },
      child,
    );

    this.nodeSubnet = new azure.network.Subnet(
      `${name}-nodes`,
      {
        resourceGroupName: rg,
        virtualNetworkName: this.vnet.name,
        addressPrefix: this.nodeSubnetCidr,
        natGateway: { id: this.natGateway.id },
        // No default outbound access: egress is the NAT gateway only.
        defaultOutboundAccess: false,
        // Lets the object-store account admit this subnet through its network rule set (Phase 6.3).
        serviceEndpoints: [{ service: "Microsoft.Storage" }],
      },
      child,
    );

    this.registerOutputs({ natIpAddress: this.natIpAddress });
  }
}
