import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";
import {
  cidrSize,
  ipsPerNode,
  privateSubnetCidrs,
  publicSubnetCidrs,
  usableIps,
  worstCaseIps,
} from "../src/providers/aws/network.js";
import { poolsForSize } from "../src/sizes.js";
import type { SizeName } from "../src/types.js";

type Net = import("../src/providers/aws/network.js").AwsNetwork;
const AZS = ["us-east-1a", "us-east-1b", "us-east-1c"];

async function build(size: SizeName): Promise<{ res: RecordedResource[]; net: Net }> {
  const res: RecordedResource[] = [];
  await pulumi.runtime.setMocks(
    {
      newResource(args) {
        res.push({ type: args.type, name: args.name, inputs: args.inputs });
        return { id: `${args.name}-id`, state: args.inputs };
      },
      call: (args) => args.inputs,
    },
    "kubeclaw-cluster",
    "test",
    false,
  );
  const { AwsNetwork } = await import("../src/providers/aws/network.js");
  const net = new AwsNetwork(`eks-${size}`, { size, azs: AZS, clusterName: "kc" });
  await Promise.all(
    [...net.natGateways, ...net.privateSubnets, ...net.publicSubnets].map(
      (r) => new Promise((resolve) => r.id.apply(resolve)),
    ),
  );
  await new Promise((r) => setTimeout(r, 50));
  return { res, net };
}

describe("AWS network IP math", () => {
  const largeMax = poolsForSize("large", { workerSpot: true }).reduce((n, p) => n + p.maxNodes, 0);

  it("budgets 131 IPs per node at 110 pods (7 prefixes + 1 warm)", () => {
    expect(ipsPerNode(110)).toBe(131);
    expect(ipsPerNode(16)).toBe(35);
    expect(() => ipsPerNode(0)).toThrow();
  });
  it("large worst case (43 nodes) fits a single private /19 even if all nodes land in one AZ", () => {
    expect(largeMax).toBe(43);
    expect(worstCaseIps(largeMax)).toBe(5633);
    const priv = privateSubnetCidrs("10.0.0.0/16", 1)[0] ?? "";
    expect(usableIps(priv)).toBe(8187);
    expect(usableIps(priv)).toBeGreaterThanOrEqual(worstCaseIps(largeMax));
  });
  it("carves non-overlapping subnets", () => {
    expect(privateSubnetCidrs("10.0.0.0/16", 3)).toEqual([
      "10.0.0.0/19",
      "10.0.32.0/19",
      "10.0.64.0/19",
    ]);
    expect(publicSubnetCidrs("10.0.0.0/16", 3)).toEqual([
      "10.0.200.0/24",
      "10.0.201.0/24",
      "10.0.202.0/24",
    ]);
    expect(() => privateSubnetCidrs("10.0.0.0/20", 1)).toThrow(/\/16/);
    expect(() => cidrSize("nope")).toThrow(/invalid CIDR/);
  });
});

describe.each([
  ["small", 1, 1],
  ["medium", 3, 3],
  ["large", 3, 3],
] as [SizeName, number, number][])("AWS network resources (%s)", (size, azs, nats) => {
  let res: RecordedResource[];
  let net: Net;
  beforeAll(async () => {
    ({ res, net } = await build(size));
  });

  it("has the right subnet, AZ and NAT counts", () => {
    const subnets = findResources(res, "aws:ec2/subnet:Subnet");
    expect(subnets).toHaveLength(azs * 2);
    expect(new Set(subnets.map((s) => s.inputs.availabilityZone)).size).toBe(azs);
    expect(findResources(res, "aws:ec2/natGateway:NatGateway")).toHaveLength(nats);
    expect(findResources(res, "aws:ec2/eip:Eip")).toHaveLength(nats);
    expect(net.azs).toHaveLength(azs);
  });
  it("tags subnets for EKS load balancers and the cluster", () => {
    const subnets = findResources(res, "aws:ec2/subnet:Subnet");
    const pub = subnets.filter(
      (s) => (s.inputs.tags as Record<string, string>)["kubernetes.io/role/elb"] === "1",
    );
    const priv = subnets.filter(
      (s) => (s.inputs.tags as Record<string, string>)["kubernetes.io/role/internal-elb"] === "1",
    );
    expect(pub).toHaveLength(azs);
    expect(priv).toHaveLength(azs);
    for (const s of subnets) {
      expect((s.inputs.tags as Record<string, string>)["kubernetes.io/cluster/kc"]).toBe("shared");
      expect(s.inputs.mapPublicIpOnLaunch).toBe(false);
    }
  });
  it("routes each private subnet to a NAT gateway", () => {
    const rts = findResources(res, "aws:ec2/routeTable:RouteTable").filter((r) =>
      r.name.includes("private-rt"),
    );
    expect(rts).toHaveLength(azs);
    for (const rt of rts) {
      const routes = rt.inputs.routes as { natGatewayId?: string }[];
      expect(routes[0]?.natGatewayId).toMatch(/-nat-\d-id$/);
    }
  });
  it("has one VPC with DNS enabled", () => {
    const vpc = findResources(res, "aws:ec2/vpc:Vpc")[0];
    expect(vpc?.inputs.enableDnsHostnames).toBe(true);
    expect(vpc?.inputs.cidrBlock).toBe("10.0.0.0/16");
  });
});

describe("AWS network validation", () => {
  it("rejects too few AZs", async () => {
    const { AwsNetwork } = await import("../src/providers/aws/network.js");
    expect(() => new AwsNetwork("x", { size: "medium", azs: ["a"], clusterName: "kc" })).toThrow(
      /3 AZ/,
    );
  });
});
