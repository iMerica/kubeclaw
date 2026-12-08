import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";
import { NODE_TAG } from "../src/providers/gcp/network.js";
import { NODE_SA_ROLES } from "../src/providers/gcp/nodepools.js";
import { buildClusterSpec } from "../src/spec.js";
import type { StackConfig } from "../src/config.js";

const POOL = "gcp:container/nodePool:NodePool";
const resources: RecordedResource[] = [];
let mod: typeof import("../src/providers/gcp/index.js");

beforeAll(async () => {
  await pulumi.runtime.setMocks(
    {
      newResource(args) {
        resources.push({ type: args.type, name: args.name, inputs: args.inputs });
        return { id: `${args.name}-id`, state: { ...args.inputs, email: "sa@proj.iam" } };
      },
      call: (args) => args.inputs,
    },
    "kubeclaw-cluster",
    "test",
    false,
  );
  mod = await import("../src/providers/gcp/index.js");
});

const base = {
  cloud: "gcp",
  size: "small",
  region: "us-central1",
  k8sVersion: "1.37",
  workerSpot: false,
  tags: {},
  gcp: { project: "proj" },
} as StackConfig;

async function build(stack: string, over: Partial<StackConfig>) {
  const spec = buildClusterSpec(stack, { ...base, ...over });
  const { gke } = mod.provisionGkeControlPlane(spec, {
    project: "proj",
    network: { controlPlane: { authorizedNetworks: [{ name: "ops", cidr: "203.0.113.0/24" }] } },
  });
  const pools = mod.provisionGkeNodePools(spec, gke, { project: "proj" });
  await Promise.all(pools.pools.map((p) => new Promise((r) => p.id.apply(r))));
  const rs = findResources(resources, POOL).filter((r) => r.name.startsWith(`${stack}-pools-`));
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return rs.map((r) => r.inputs as Record<string, any>);
}

const EXPECT = {
  small: {
    machines: ["c3-standard-4", "c3-standard-4"],
    bounds: [
      [1, 1],
      [1, 2],
    ],
  },
  medium: {
    machines: ["c3-standard-4", "c3-standard-8"],
    bounds: [
      [3, 3],
      [2, 6],
    ],
  },
  large: {
    machines: ["c3-standard-8", "c3d-standard-16"],
    bounds: [
      [3, 3],
      [3, 20],
    ],
  },
} as const;

describe.each(["small", "medium", "large"] as const)("GKE node pools (%s)", (size) => {
  it("has system + workers with expected machines and autoscaling", async () => {
    const pools = await build(`np-${size}`, { size });
    expect(pools.map((p) => p.name)).toEqual(["system", "workers"]);
    expect(pools.map((p) => p.nodeConfig.machineType)).toEqual(EXPECT[size].machines);
    expect(
      pools.map((p) => [p.autoscaling.totalMinNodeCount, p.autoscaling.totalMaxNodeCount]),
    ).toEqual(EXPECT[size].bounds);
  });
  it("sets security, taints, labels, tags and upgrade settings", async () => {
    const pools = await build(`nq-${size}`, { size });
    for (const p of pools) {
      expect(p.nodeConfig.workloadMetadataConfig).toEqual({ mode: "GKE_METADATA" });
      expect(p.nodeConfig.taints).toEqual([
        {
          key: "startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep",
          value: "pending",
          effect: "NO_SCHEDULE",
        },
      ]);
      expect(p.nodeConfig.tags).toEqual([NODE_TAG]);
      expect(p.nodeConfig.spot).toBe(false);
      expect(p.nodeConfig.diskType).toBe("pd-balanced");
      expect(p.nodeConfig.imageType).toBe("COS_CONTAINERD");
      expect(p.management).toEqual({ autoRepair: true, autoUpgrade: true });
      expect(p.upgradeSettings.strategy).toBe("SURGE");
      expect(["system", "workers"]).toContain(p.nodeConfig.labels["kubeclaw.ai/pool"]);
    }
  });
});

describe("GKE node pools (extras)", () => {
  it("adds a spot workers pool on large with min 0", async () => {
    const pools = await build("np-spot", { size: "large", workerSpot: true });
    expect(pools).toHaveLength(3);
    const spot = pools.find((p) => p.nodeConfig.spot === true)!;
    expect(spot.name).toBe("workers-spot");
    expect(spot.autoscaling.totalMinNodeCount).toBe(0);
    expect(pools.filter((p) => p.nodeConfig.spot)).toHaveLength(1);
  });
  it("never puts a worker pool below c3-standard-4", async () => {
    for (const size of ["small", "medium", "large"] as const) {
      const pools = await build(`nf-${size}`, { size, workerSpot: size === "large" });
      for (const p of pools.filter((x) => x.nodeConfig.labels["kubeclaw.ai/pool"] === "workers")) {
        const m = /^c3d?-standard-(\d+)$/.exec(p.nodeConfig.machineType as string);
        expect(m, p.nodeConfig.machineType).not.toBeNull();
        expect(Number(m![1])).toBeGreaterThanOrEqual(4);
      }
    }
  });
  it("creates a dedicated node SA with least-privilege roles", async () => {
    await build("np-sa", {});
    const sa = findResources(resources, "gcp:serviceaccount/account:Account").find((r) =>
      r.name.startsWith("np-sa-pools"),
    )!;
    expect(sa.inputs.accountId).toBe("np-sa-nodes");
    const roles = findResources(resources, "gcp:projects/iAMMember:IAMMember")
      .filter((r) => r.name.startsWith("np-sa-pools"))
      .map((r) => r.inputs.role);
    expect(roles.sort()).toEqual([...NODE_SA_ROLES].sort());
    expect(roles).not.toContain("roles/editor");
    const pools = await build("np-sa2", {});
    expect(pools[0]!.nodeConfig.serviceAccount).toBeDefined();
  });
});
