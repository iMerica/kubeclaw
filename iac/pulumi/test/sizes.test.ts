import { describe, expect, it } from "vitest";
import { SIZE_PROFILES, poolsForSize, topologyForSize } from "../src/sizes.js";

describe("size profiles", () => {
  it("matches OVERVIEW section 7", () => {
    const shape = (s: "small" | "medium" | "large") =>
      poolsForSize(s, { workerSpot: false }).map((p) => [
        p.role,
        p.vcpu,
        p.memoryGiB,
        p.minNodes,
        p.maxNodes,
      ]);
    expect(shape("small")).toEqual([
      ["system", 4, 16, 1, 1],
      ["workers", 4, 16, 1, 2],
    ]);
    expect(shape("medium")).toEqual([
      ["system", 4, 16, 3, 3],
      ["workers", 8, 32, 2, 6],
    ]);
    expect(shape("large")).toEqual([
      ["system", 8, 32, 3, 3],
      ["workers", 16, 64, 3, 20],
    ]);
    expect(topologyForSize("small")).toBe("zonal");
    expect(topologyForSize("medium")).toBe("regional");
    expect(topologyForSize("large")).toBe("regional");
  });
  it("labels pools and carries only the startup taint", () => {
    for (const s of Object.keys(SIZE_PROFILES) as Array<keyof typeof SIZE_PROFILES>) {
      for (const p of poolsForSize(s, { workerSpot: false })) {
        expect(p.labels["kubeclaw.ai/pool"]).toBe(p.role);
        expect(p.taints).toEqual([
          { key: "kubeclaw.ai/node-prep", value: "pending", effect: "NoSchedule" },
        ]);
        expect(p.spot).toBe(false);
      }
    }
  });
  it("spot pool is large-only, opt-in, min 0", () => {
    expect(poolsForSize("large", { workerSpot: false })).toHaveLength(2);
    const pools = poolsForSize("large", { workerSpot: true });
    const spot = pools[2]!;
    expect(spot).toMatchObject({ role: "workers", spot: true, minNodes: 0 });
    expect(spot.labels["kubeclaw.ai/capacity"]).toBe("spot");
    expect(pools.filter((p) => p.role === "system" && p.spot)).toHaveLength(0);
    expect(() => poolsForSize("medium", { workerSpot: true })).toThrow(/large/);
  });
  it("returns copies", () => {
    poolsForSize("small", { workerSpot: false })[0]!.labels["x"] = "y";
    expect(SIZE_PROFILES.small.pools[0]!.labels["x"]).toBeUndefined();
  });
});
