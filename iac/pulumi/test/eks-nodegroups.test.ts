import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";
import { runResourcePolicy } from "../policy/testing.js";
import { workerPoolTaints } from "../policy/policies/worker-pool-taints.js";
import { buildClusterSpec } from "../src/spec.js";
import type { StackConfig } from "../src/config.js";

const resources: RecordedResource[] = [];
let n = 0;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Inputs = Record<string, any>;

beforeAll(async () => {
  await pulumi.runtime.setMocks(
    {
      newResource(args) {
        resources.push({ type: args.type, name: args.name, inputs: args.inputs });
        return { id: `${args.name}-id`, state: { ...args.inputs, latestVersion: 1 } };
      },
      call: (args) => args.inputs,
    },
    "kubeclaw-cluster",
    "test",
    false,
  );
});

async function build(over: Partial<StackConfig> = {}, extra: Inputs = {}) {
  const { AwsNetwork } = await import("../src/providers/aws/network.js");
  const { EksCluster } = await import("../src/providers/aws/cluster.js");
  const { EksNodeGroups } = await import("../src/providers/aws/nodegroups.js");
  const stack = `ng${n++}`;
  const spec = buildClusterSpec(stack, {
    cloud: "aws",
    size: "small",
    region: "us-east-1",
    k8sVersion: "1.37",
    workerSpot: false,
    tags: {},
    ...over,
  } as StackConfig);
  const net = new AwsNetwork(`${stack}-net`, {
    size: spec.size,
    azs: ["a", "b", "c"].map((z) => `us-east-1${z}`),
    clusterName: stack,
  });
  const eks = new EksCluster(stack, {
    spec,
    network: net,
    adminPrincipalArn: "arn:aws:iam::111111111111:role/admin",
    publicAccessCidrs: ["203.0.113.7/32"],
  });
  const ng = new EksNodeGroups(`${stack}-ng`, { spec, eks, network: net, ...extra });
  await Promise.all(ng.groups.map((g) => new Promise((r) => g.id.apply(r))));
  const pick = (type: string) =>
    findResources(resources, type)
      .filter((r) => r.name.startsWith(`${stack}-ng-`))
      .map((r) => ({ name: r.name, i: r.inputs as Inputs }));
  return {
    stack,
    groups: pick("aws:eks/nodeGroup:NodeGroup"),
    lts: pick("aws:ec2/launchTemplate:LaunchTemplate"),
    role: findResources(resources, "aws:iam/role:Role").find(
      (r) => r.name === `${stack}-ng-node-role`,
    )!.inputs as Inputs,
    spec,
  };
}

const EXPECT = {
  small: {
    machines: ["m7i.xlarge", "m7i.xlarge"],
    bounds: [
      [1, 1],
      [1, 2],
    ],
  },
  medium: {
    machines: ["m7i.xlarge", "m7i.2xlarge"],
    bounds: [
      [3, 3],
      [2, 6],
    ],
  },
  large: {
    machines: ["m7i.2xlarge", "m7i.4xlarge"],
    bounds: [
      [3, 3],
      [3, 20],
    ],
  },
} as const;

describe.each(["small", "medium", "large"] as const)("EKS node groups (%s)", (size) => {
  it("has system + workers with expected machines, scaling and labels", async () => {
    const { groups } = await build({ size });
    expect(groups.map((g) => g.i.nodeGroupName.replace(/^ng\d+-/, ""))).toEqual([
      "system",
      "workers",
    ]);
    groups.forEach((g, i) => {
      expect(g.i.instanceTypes).toEqual([EXPECT[size].machines[i]]);
      expect([g.i.scalingConfig.minSize, g.i.scalingConfig.maxSize]).toEqual(
        EXPECT[size].bounds[i],
      );
      expect(g.i.capacityType).toBe("ON_DEMAND");
      expect(g.i.amiType).toBe("AL2023_x86_64_STANDARD");
      expect(g.i.labels["kubeclaw.ai/pool"]).toBe(["system", "workers"][i]);
    });
  });
  it("carries only the startup taint and passes worker-pool-taints", async () => {
    const { groups } = await build({ size });
    for (const g of groups) {
      expect(g.i.taints).toEqual([
        {
          key: "startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep",
          value: "pending",
          effect: "NO_SCHEDULE",
        },
      ]);
    }
    const v = runResourcePolicy(
      workerPoolTaints,
      groups.map((g) => ({ type: "aws:eks/nodeGroup:NodeGroup", name: g.name, props: g.i })),
    );
    expect(v).toEqual([]);
  });
  it("launch template: IMDSv2, gp3 encrypted root, maxPods 110", async () => {
    const { lts } = await build({ size });
    expect(lts).toHaveLength(2);
    for (const lt of lts) {
      expect(lt.i.metadataOptions.httpTokens).toBe("required");
      expect(lt.i.metadataOptions.httpPutResponseHopLimit).toBe(1);
      const ebs = lt.i.blockDeviceMappings[0].ebs;
      expect(ebs.volumeType).toBe("gp3");
      expect(ebs.volumeSize).toBe(100);
      expect(ebs.encrypted).toBe("true");
      const ud = Buffer.from(lt.i.userData, "base64").toString();
      expect(ud).toContain("kind: NodeConfig");
      expect(ud).toContain("maxPods: 110");
    }
  });
});

describe("EKS node groups (options)", () => {
  it("spot group only on large with workerSpot, min 0, never system", async () => {
    const { groups } = await build({ size: "large", workerSpot: true });
    expect(groups).toHaveLength(3);
    const spot = groups[2]!;
    expect(spot.i.nodeGroupName).toMatch(/workers-spot$/);
    expect(spot.i.capacityType).toBe("SPOT");
    expect(spot.i.scalingConfig.minSize).toBe(0);
    expect(spot.i.labels["kubeclaw.ai/capacity"]).toBe("spot");
    expect(groups[0]!.i.capacityType).toBe("ON_DEMAND");
    const { groups: g2 } = await build({ size: "small" });
    expect(g2.some((g) => g.i.capacityType === "SPOT")).toBe(false);
  });
  it("node role has only worker, CNI and ECR read policies; SSM is opt-in", async () => {
    const { role } = await build();
    expect(role.managedPolicyArns).toEqual([
      "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
      "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
      "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
    ]);
    const { role: r2 } = await build({}, { enableSsm: true });
    expect(r2.managedPolicyArns).toContain("arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore");
  });
  it("bottlerocket sets max-pods via TOML and its own AMI type", async () => {
    const { groups, lts } = await build({}, { amiFamily: "bottlerocket" });
    expect(groups[0]!.i.amiType).toBe("BOTTLEROCKET_x86_64");
    expect(Buffer.from(lts[0]!.i.userData, "base64").toString()).toContain("max-pods = 110");
  });
  it("maxPods follows the network subnet sizing assumption", async () => {
    const { DEFAULT_MAX_PODS_PER_NODE } = await import("../src/providers/aws/network.js");
    expect(DEFAULT_MAX_PODS_PER_NODE).toBe(110);
  });
});
