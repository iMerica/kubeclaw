import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";
import { runResourcePolicy } from "../policy/testing.js";
import { noKubeclawComponents } from "../policy/policies/no-kubeclaw-components.js";
import { buildClusterSpec } from "../src/spec.js";
import type { StackConfig } from "../src/config.js";

const resources: RecordedResource[] = [];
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

async function build(size: "small" | "large") {
  const k8s = await import("@pulumi/kubernetes");
  const { AwsNetwork } = await import("../src/providers/aws/network.js");
  const { EksCluster } = await import("../src/providers/aws/cluster.js");
  const { EksNodeGroups } = await import("../src/providers/aws/nodegroups.js");
  const { ClusterAutoscaler } = await import("../src/providers/aws/autoscaler.js");
  const stack = `as${size}`;
  const spec = buildClusterSpec(stack, {
    cloud: "aws",
    size,
    region: "us-east-1",
    k8sVersion: "1.37",
    workerSpot: size === "large",
    tags: {},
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
  const groups = new EksNodeGroups(`${stack}-ng`, { spec, eks, network: net });
  const k8sProvider = new k8s.Provider(`${stack}-k8s`, {});
  const ca = new ClusterAutoscaler(`${stack}-autoscaler`, {
    spec,
    eks,
    groups,
    accountId: "111111111111",
    k8sProvider,
  });
  await new Promise((r) => ca.release.id.apply(r));
  const pick = (type: string) =>
    findResources(resources, type)
      .filter((r) => r.name.startsWith(`${stack}-autoscaler-`))
      .map((r) => r.inputs as Inputs);
  return { stack, spec, ca, pick };
}

describe("Cluster Autoscaler (ADR-IAC-006)", () => {
  it("installs the pinned chart with auto-discovery and a fixed ServiceAccount", async () => {
    const { pick, stack } = await build("small");
    const [rel] = pick("kubernetes:helm.sh/v3:Release");
    expect(rel).toMatchObject({
      chart: "cluster-autoscaler",
      version: "9.61.0",
      namespace: "kube-system",
      repositoryOpts: { repo: "https://kubernetes.github.io/autoscaler" },
    });
    expect(rel!["values"]).toMatchObject({
      cloudProvider: "aws",
      awsRegion: "us-east-1",
      autoDiscovery: { clusterName: stack },
      image: { tag: "v1.37.0" },
      rbac: { serviceAccount: { name: "cluster-autoscaler" } },
    });
  });

  it("binds a Pod Identity role to kube-system/cluster-autoscaler", async () => {
    const { pick } = await build("small");
    const [assoc] = pick("aws:eks/podIdentityAssociation:PodIdentityAssociation");
    expect(assoc).toMatchObject({ namespace: "kube-system", serviceAccount: "cluster-autoscaler" });
    const [role] = pick("aws:iam/role:Role");
    expect(JSON.parse(role!["assumeRolePolicy"])).toMatchObject({
      Statement: [{ Principal: { Service: "pods.eks.amazonaws.com" } }],
    });
  });

  it("scopes mutating actions to the stack's node group ASGs and the owned tag", async () => {
    const { pick, stack, spec } = await build("large");
    const [rp] = pick("aws:iam/rolePolicy:RolePolicy");
    const doc = JSON.parse(rp!["policy"]);
    const read = doc.Statement.find((s: Inputs) => s.Sid === "Read");
    const write = doc.Statement.find((s: Inputs) => s.Sid === "ScaleOwnNodeGroups");
    expect(read.Resource).toBe("*");
    expect(read.Action.every((a: string) => /Describe|Get/.test(a))).toBe(true);
    expect(write.Action).toEqual([
      "autoscaling:SetDesiredCapacity",
      "autoscaling:TerminateInstanceInAutoScalingGroup",
    ]);
    expect(write.Condition.StringEquals[`aws:ResourceTag/k8s.io/cluster-autoscaler/${stack}`]).toBe(
      "owned",
    );
    expect(write.Resource).toHaveLength(spec.pools.length);
    for (const r of write.Resource) {
      expect(r).toMatch(
        new RegExp(
          `^arn:aws:autoscaling:us-east-1:111111111111:autoScalingGroup:\\*:autoScalingGroupName/eks-${stack}-`,
        ),
      );
    }
    expect(JSON.stringify(doc)).not.toContain('"Resource":"*","Condition"');
  });

  it("passes the no-kubeclaw-components policy", async () => {
    const { pick } = await build("small");
    const [rel] = pick("kubernetes:helm.sh/v3:Release");
    expect(
      runResourcePolicy(noKubeclawComponents, [
        { type: "kubernetes:helm.sh/v3:Release", props: rel! },
      ]),
    ).toEqual([]);
  });
});
