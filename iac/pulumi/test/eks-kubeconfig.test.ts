import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";
import { buildClusterSpec } from "../src/spec.js";
import type { StackConfig } from "../src/config.js";
import { buildEksKubeconfig, eksContextName } from "../src/providers/aws/kubeconfig.js";

const resources: RecordedResource[] = [];
let createAwsProvider: typeof import("../src/providers/aws/index.js").createAwsProvider;

beforeAll(async () => {
  await pulumi.runtime.setMocks(
    {
      newResource(args) {
        resources.push({ type: args.type, name: args.name, inputs: args.inputs });
        const state: Record<string, unknown> = { ...args.inputs };
        if (args.type === "aws:eks/cluster:Cluster") {
          state.endpoint = "https://ABCDEF.gr7.us-east-1.eks.amazonaws.com";
          state.certificateAuthority = { data: "Q0FEQVRB" };
        }
        if (args.type === "aws:s3/bucketV2:BucketV2")
          state.arn = `arn:aws:s3:::${String(args.inputs["bucket"])}`;
        return { id: `${args.name}-id`, state };
      },
      call: (args) => args.inputs,
    },
    "kubeclaw-cluster",
    "test",
    false,
  );
  ({ createAwsProvider } = await import("../src/providers/aws/index.js"));
});

describe("buildEksKubeconfig", () => {
  const ctx = eksContextName("us-east-1", "123456789012", "aws-small");
  const raw = buildEksKubeconfig({
    context: ctx,
    clusterName: "aws-small",
    region: "us-east-1",
    endpoint: "https://ABCDEF.gr7.us-east-1.eks.amazonaws.com",
    caCertificate: "Q0FEQVRB",
  });
  const doc = JSON.parse(raw);
  it("uses aws eks get-token exec auth", () => {
    const exec = doc.users[0].user.exec;
    expect(exec.command).toBe("aws");
    expect(exec.args).toEqual([
      "eks",
      "get-token",
      "--cluster-name",
      "aws-small",
      "--region",
      "us-east-1",
    ]);
    expect(doc["current-context"]).toBe("arn:aws:eks:us-east-1:123456789012:cluster/aws-small");
  });
  it("contains no static credentials", () => {
    for (const k of ["token", "client-key", "client-certificate", "password", "username"]) {
      expect(raw).not.toContain(`"${k}`);
    }
    expect(Object.keys(doc.users[0].user)).toEqual(["exec"]);
  });
});

describe("aws provider provision()", () => {
  const cfg = {
    cloud: "aws",
    size: "small",
    region: "us-east-1",
    zones: ["us-east-1a"],
    k8sVersion: "1.37",
    workerSpot: false,
    tags: {},
  } as unknown as StackConfig;
  const options = {
    accountId: "123456789012",
    adminPrincipalArn: "arn:aws:iam::123456789012:role/admin",
    cluster: { publicAccessCidrs: ["203.0.113.7/32"] },
  };

  it("returns a full ClusterResult", async () => {
    const spec = buildClusterSpec("aws-small", cfg);
    const r = createAwsProvider(options).provision(spec);
    expect(r.cni).toBe("vpc-cni-strict");
    expect(r.defaultStorageClass).toBe("gp3");
    const kc = await new Promise<string>((res) => r.kubeconfig.apply(res));
    const doc = JSON.parse(kc);
    expect(doc.clusters[0].cluster.server).toBe("https://ABCDEF.gr7.us-east-1.eks.amazonaws.com");
    expect(doc.clusters[0].cluster["certificate-authority-data"]).toBe("Q0FEQVRB");
    expect(await new Promise((res) => r.clusterName.apply(res))).toBe("aws-small");
    expect(await new Promise((res) => r.objectStore.bucket.apply(res))).toBe(
      "kubeclaw-aws-small-snapshots-123456789012",
    );
    expect(r.k8sProvider).toBeDefined();
    // The provider depends on the node groups, so its URN settles after they register.
    await new Promise((res) => r.k8sProvider.urn.apply(res));
    expect(findResources(resources, "aws:eks/nodeGroup:NodeGroup").length).toBe(2);
    expect(findResources(resources, "aws:eks/fargateProfile:FargateProfile")).toEqual([]);
  });

  it("requires account id and admin principal", () => {
    const spec = buildClusterSpec("aws-x", cfg);
    expect(() => createAwsProvider().provision(spec)).toThrow(/adminPrincipalArn/);
  });
});
