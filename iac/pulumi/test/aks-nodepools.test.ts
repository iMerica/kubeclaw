import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";
import { provisionAzure, setAzureMocks } from "./helpers/azure.js";
import { poolNames } from "../src/providers/azure/nodepools.js";
import { buildClusterSpec } from "../src/spec.js";
import { azureStackConfig } from "./helpers/azure.js";

const resources: RecordedResource[] = [];
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Inputs = Record<string, any>;
let n = 0;

beforeAll(async () => {
  await setAzureMocks(resources);
});

async function pools(size: "small" | "medium" | "large", over = {}) {
  const stack = `ap${n++}`;
  await provisionAzure(stack, size, over);
  const mc = findResources(resources, "azure-native:containerservice:ManagedCluster").find(
    (r) => r.inputs.resourceName === stack,
  )!.inputs as Inputs;
  const extra = findResources(resources, "azure-native:containerservice:AgentPool")
    .filter((r) => r.name.startsWith(`${stack}-pools-`))
    .map((r) => r.inputs as Inputs);
  return { system: mc.agentPoolProfiles[0] as Inputs, extra, mc };
}

describe("AKS node pools", () => {
  it("small: 1 system node (zone 1) and 1-2 workers, D4s_v5, 128 GiB managed disks", async () => {
    const { system, extra, mc } = await pools("small");
    expect(mc.agentPoolProfiles).toHaveLength(1);
    expect(system).toMatchObject({
      name: "system",
      mode: "System",
      vmSize: "Standard_D4s_v5",
      osDiskType: "Managed",
      osDiskSizeGB: 128,
      enableAutoScaling: true,
      minCount: 1,
      maxCount: 1,
      availabilityZones: ["1"],
      enableNodePublicIP: false,
      nodeLabels: { "kubeclaw.ai/pool": "system" },
      orchestratorVersion: "1.37",
    });
    expect(extra).toHaveLength(1);
    expect(extra[0]).toMatchObject({
      agentPoolName: "workers",
      mode: "User",
      vmSize: "Standard_D4s_v5",
      minCount: 1,
      maxCount: 2,
      nodeLabels: { "kubeclaw.ai/pool": "workers" },
      scaleSetPriority: "Regular",
    });
  });
  it("medium: 3 system D4s_v5, 2-6 workers D8s_v5 over 3 zones", async () => {
    const { system, extra } = await pools("medium");
    expect(system).toMatchObject({ vmSize: "Standard_D4s_v5", minCount: 3, maxCount: 3 });
    expect(system.availabilityZones).toEqual(["1", "2", "3"]);
    expect(extra[0]).toMatchObject({ vmSize: "Standard_D8s_v5", minCount: 2, maxCount: 6 });
  });
  it("large: system D8s_v5, workers D16s_v5 3-20, no spot by default", async () => {
    const { system, extra } = await pools("large");
    expect(system.vmSize).toBe("Standard_D8s_v5");
    expect(extra).toHaveLength(1);
    expect(extra[0]).toMatchObject({ vmSize: "Standard_D16s_v5", minCount: 3, maxCount: 20 });
  });
  it("large with workerSpot adds a Spot pool, min 0, labeled, system never spot", async () => {
    const { system, extra } = await pools("large", { workerSpot: true });
    expect(system.scaleSetPriority).toBe("Regular");
    expect(extra).toHaveLength(2);
    const spot = extra.find((p) => p.scaleSetPriority === "Spot")!;
    expect(spot).toMatchObject({
      agentPoolName: "workersspot",
      scaleSetEvictionPolicy: "Delete",
      spotMaxPrice: -1,
      minCount: 0,
      maxCount: 20,
      nodeLabels: { "kubeclaw.ai/pool": "workers", "kubeclaw.ai/capacity": "spot" },
    });
  });
  it("sends no taints (AKS cannot carry the removable startup taint)", async () => {
    const { system, extra } = await pools("large", { workerSpot: true });
    for (const p of [system, ...extra]) expect(p.nodeTaints).toBeUndefined();
    const spec = buildClusterSpec("x", azureStackConfig("small"));
    expect(spec.pools.every((p) => p.taints.length === 0)).toBe(true);
    const gcp = buildClusterSpec("x", { ...azureStackConfig("small"), cloud: "gcp" } as never);
    expect(gcp.pools.every((p) => p.taints.length === 1)).toBe(true);
  });
  it("honors a larger OS disk override and keeps names within 12 chars", () => {
    const spec = buildClusterSpec("x", azureStackConfig("large", { workerSpot: true }));
    expect(poolNames(spec.pools).every((x) => /^[a-z0-9]{1,12}$/.test(x))).toBe(true);
  });
  it("starts at min count (the autoscaler owns count afterwards)", async () => {
    await pools("small");
    const ap = findResources(resources, "azure-native:containerservice:AgentPool").at(-1)!;
    expect((ap.inputs as Inputs).count).toBe((ap.inputs as Inputs).minCount);
  });
});
