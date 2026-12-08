import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";
import { BETA_CERT_APIS, BETA_CERT_APIS_LABEL } from "../src/providers/gcp/cluster.js";
import { buildClusterSpec } from "../src/spec.js";
import type { StackConfig } from "../src/config.js";

const CLUSTER = "gcp:container/cluster:Cluster";
const resources: RecordedResource[] = [];
let provision: typeof import("../src/providers/gcp/index.js").provisionGkeControlPlane;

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
  ({ provisionGkeControlPlane: provision } = await import("../src/providers/gcp/index.js"));
});

const base: StackConfig = {
  cloud: "gcp",
  size: "small",
  region: "us-central1",
  k8sVersion: "1.37",
  workerSpot: false,
  tags: {},
  gcp: { project: "proj" },
} as StackConfig;

async function build(stack: string, over: Partial<StackConfig>, project = "proj") {
  const spec = buildClusterSpec(stack, { ...base, ...over });
  const { network, gke } = provision(spec, {
    project,
    network: { controlPlane: { authorizedNetworks: [{ name: "ops", cidr: "203.0.113.0/24" }] } },
  });
  await new Promise((resolve) => gke.cluster.id.apply(resolve));
  const r = findResources(resources, CLUSTER).find((x) => x.inputs.name === stack)!;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return { r, network, gke, inputs: r.inputs as Record<string, any> };
}

describe("GKE cluster (small, 1.37)", () => {
  it("is Standard, Dataplane V2, VPC-native", async () => {
    const { inputs } = await build("s1", {});
    expect("enableAutopilot" in inputs).toBe(false);
    expect(inputs.datapathProvider).toBe("ADVANCED_DATAPATH");
    expect(inputs.networkingMode).toBe("VPC_NATIVE");
    expect(inputs.enableShieldedNodes).toBe(true);
  });
  it("sets Workload Identity", async () => {
    const { inputs } = await build("s2", {});
    expect(inputs.workloadIdentityConfig).toEqual({ workloadPool: "proj.svc.id.goog" });
  });
  it("targets 1.37 on Rapid with no beta APIs", async () => {
    const { inputs } = await build("s3", {});
    expect(inputs.minMasterVersion).toBe("1.37");
    expect(inputs.nodeVersion).toBeUndefined(); // invalid with removeDefaultNodePool
    expect(inputs.releaseChannel).toEqual({ channel: "RAPID" });
    expect("enableK8sBetaApis" in inputs).toBe(false);
    expect(inputs.resourceLabels[BETA_CERT_APIS_LABEL]).toBeUndefined();
  });
  it("removes the default pool, small is zonal with deletion protection off", async () => {
    const { inputs } = await build("s4", {});
    expect(inputs.removeDefaultNodePool).toBe(true);
    expect(inputs.initialNodeCount).toBe(1);
    expect(inputs.location).toBe("us-central1-a");
    expect(inputs.deletionProtection).toBe(false);
  });
  it("uses network ranges, private nodes and authorized networks", async () => {
    const { inputs } = await build("s5", {});
    expect(inputs.ipAllocationPolicy).toEqual({
      clusterSecondaryRangeName: "s5-net-pods",
      servicesSecondaryRangeName: "s5-net-services",
    });
    expect(inputs.privateClusterConfig).toEqual({
      enablePrivateNodes: true,
      enablePrivateEndpoint: false,
      masterIpv4CidrBlock: "172.16.0.0/28",
    });
    expect(inputs.masterAuthorizedNetworksConfig.cidrBlocks).toEqual([
      { displayName: "ops", cidrBlock: "203.0.113.0/24" },
    ]);
  });
  it("system-only logging and monitoring, daily maintenance window", async () => {
    const { inputs } = await build("s6", {});
    expect(inputs.loggingConfig.enableComponents).toEqual(["SYSTEM_COMPONENTS"]);
    expect(inputs.monitoringConfig.enableComponents).toEqual(["SYSTEM_COMPONENTS"]);
    expect(inputs.maintenancePolicy.dailyMaintenanceWindow.startTime).toBe("03:00");
  });
  it("sets no GKE-managed Agent Substrate, Agent Gateway or Sandbox fields", async () => {
    const { inputs } = await build("s7", {});
    const dump = JSON.stringify(inputs).toLowerCase();
    for (const bad of ["substrate", "agentgateway", "agent_gateway", "sandbox", "gvisor"]) {
      expect(dump).not.toContain(bad);
    }
  });
});

describe("GKE cluster (medium/large)", () => {
  it("is regional with deletion protection on", async () => {
    const { inputs } = await build("m1", { size: "medium" });
    expect(inputs.location).toBe("us-central1");
    expect(inputs.deletionProtection).toBe(true);
  });
  it("passes through explicit zones", async () => {
    const { inputs } = await build("m2", {
      size: "large",
      zones: ["us-central1-a", "us-central1-b", "us-central1-c"],
    });
    expect(inputs.nodeLocations).toEqual(["us-central1-a", "us-central1-b", "us-central1-c"]);
  });
});

describe("GKE cluster (1.36 expert override)", () => {
  it("enables exactly the two certificate beta APIs and the acknowledgement label", async () => {
    const { inputs } = await build("o1", { k8sVersion: "1.36" });
    expect(inputs.enableK8sBetaApis).toEqual({ enabledApis: [...BETA_CERT_APIS] });
    expect(inputs.enableK8sBetaApis.enabledApis).toHaveLength(2);
    expect(inputs.resourceLabels[BETA_CERT_APIS_LABEL]).toBe("enabled");
    expect(inputs.releaseChannel).toEqual({ channel: "REGULAR" });
  });
});
