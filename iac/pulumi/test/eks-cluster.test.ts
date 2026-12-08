import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";
import { DEFAULT_ADDON_VERSIONS } from "../src/providers/aws/cluster.js";
import { runResourcePolicy, runStackPolicy } from "../policy/testing.js";
import { eksNoFargate } from "../policy/policies/eks-no-fargate.js";
import { eksEnforcingCni } from "../policy/policies/enforcing-cni.js";
import { k8sVersionFloor } from "../policy/policies/k8s-version-floor.js";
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
        return { id: `${args.name}-id`, state: args.inputs };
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
  const stack = `eks${n++}`;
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
    ...extra,
  });
  await new Promise((r) => eks.cluster.id.apply(r));
  await Promise.all(Object.values(eks.addons).map((a) => new Promise((r) => a.id.apply(r))));
  const cluster = findResources(resources, "aws:eks/cluster:Cluster").find(
    (r) => r.inputs.name === stack,
  )!;
  const addons = findResources(resources, "aws:eks/addon:Addon").filter((r) =>
    r.name.startsWith(`${stack}-`),
  );
  return { stack, inputs: cluster.inputs as Inputs, addons };
}

describe("EKS cluster", () => {
  it("is 1.37 with access entries only and KMS secrets encryption", async () => {
    const { inputs } = await build();
    expect(inputs.version).toBe("1.37");
    expect(inputs.accessConfig.authenticationMode).toBe("API");
    expect(inputs.accessConfig.bootstrapClusterCreatorAdminPermissions).toBe(false);
    expect(inputs.encryptionConfig.resources).toEqual(["secrets"]);
    expect(inputs.enabledClusterLogTypes).toContain("audit");
    expect(inputs.computeConfig).toBeUndefined();
  });
  it("creates an admin access entry with the cluster admin policy", async () => {
    const { stack } = await build();
    const e = findResources(resources, "aws:eks/accessEntry:AccessEntry").find(
      (r) => r.name === `${stack}-admin-entry`,
    )!;
    expect(e.inputs.principalArn).toBe("arn:aws:iam::111111111111:role/admin");
    const a = findResources(
      resources,
      "aws:eks/accessPolicyAssociation:AccessPolicyAssociation",
    ).find((r) => r.name === `${stack}-admin-policy`)!;
    expect(a.inputs.policyArn).toMatch(/AmazonEKSClusterAdminPolicy$/);
  });
  it("has no Fargate profiles", async () => {
    await build();
    expect(findResources(resources, "aws:eks/fargateProfile:FargateProfile")).toEqual([]);
  });
  it("endpoint and log toggles work", async () => {
    const { inputs } = await build({}, { endpointPublicAccess: false, logTypes: [] });
    expect(inputs.vpcConfig.endpointPublicAccess).toBe(false);
    expect(inputs.enabledClusterLogTypes).toEqual([]);
  });
  it("public endpoint requires explicit CIDRs and rejects 0.0.0.0/0", async () => {
    await expect(build({}, { publicAccessCidrs: [] })).rejects.toThrow(/publicAccessCidrs/);
    await expect(build({}, { publicAccessCidrs: ["0.0.0.0/0"] })).rejects.toThrow(/0\.0\.0\.0\/0/);
    const { inputs } = await build({}, { publicAccessCidrs: ["203.0.113.7/32"] });
    expect(inputs.vpcConfig.publicAccessCidrs).toEqual(["203.0.113.7/32"]);
  });
  it("deletion protection defaults on for medium only", async () => {
    expect((await build({ size: "small" })).inputs.deletionProtection).toBe(false);
    expect((await build({ size: "medium" })).inputs.deletionProtection).toBe(true);
  });
});

describe("EKS add-ons", () => {
  it("vpc-cni enforces NetworkPolicy strictly with prefix delegation", async () => {
    const { addons } = await build();
    const cni = addons.find((a) => a.inputs.addonName === "vpc-cni")!;
    const cfg = JSON.parse(cni.inputs.configurationValues as string);
    expect(cfg.enableNetworkPolicy).toBe("true");
    expect(cfg.env.NETWORK_POLICY_ENFORCING_MODE).toBe("strict");
    expect(cfg.env.ENABLE_PREFIX_DELEGATION).toBe("true");
    expect(cfg.env.WARM_PREFIX_TARGET).toBe("1");
  });
  it("installs the five add-ons, each with a pinned version", async () => {
    const { addons } = await build();
    expect(addons.map((a) => a.inputs.addonName).sort()).toEqual(
      Object.keys(DEFAULT_ADDON_VERSIONS).sort(),
    );
    for (const a of addons)
      expect(a.inputs.addonVersion).toBe(
        DEFAULT_ADDON_VERSIONS[a.inputs.addonName as keyof typeof DEFAULT_ADDON_VERSIONS],
      );
    for (const v of Object.values(DEFAULT_ADDON_VERSIONS))
      expect(v).toMatch(/^v\d+\.\d+\.\d+-eksbuild\.\d+$/);
  });
  it("EBS CSI uses a Pod Identity association", async () => {
    const { addons } = await build();
    const csi = addons.find((a) => a.inputs.addonName === "aws-ebs-csi-driver")!;
    expect((csi.inputs.podIdentityAssociations as Inputs[])[0]?.serviceAccount).toBe(
      "ebs-csi-controller-sa",
    );
  });
  it("versions can be overridden", async () => {
    const { addons } = await build({}, { addonVersions: { coredns: "v9.9.9-eksbuild.9" } });
    expect(addons.find((a) => a.inputs.addonName === "coredns")!.inputs.addonVersion).toBe(
      "v9.9.9-eksbuild.9",
    );
  });
});

describe("policy pack on the recorded resources", () => {
  it("eks-no-fargate, k8s-version-floor and enforcing-cni pass", async () => {
    const { stack } = await build();
    const fake = resources
      .filter((r) => r.name.startsWith(`${stack}-`) || r.inputs.name === stack)
      .map((r) => ({ type: r.type, name: r.name, props: r.inputs }));
    expect(runResourcePolicy(eksNoFargate, fake)).toEqual([]);
    expect(runStackPolicy(k8sVersionFloor, fake)).toEqual([]);
    expect(runStackPolicy(eksEnforcingCni, fake)).toEqual([]);
    expect(fake.some((r) => r.type === "aws:eks/cluster:Cluster")).toBe(true);
  });
});
