import { describe, expect, it } from "vitest";
import { parseStackConfig } from "../src/config.js";
import { getProvider } from "../src/providers/registry.js";
import { buildClusterSpec, validatePools } from "../src/spec.js";
import { poolsForSize } from "../src/sizes.js";

const cfg = (extra: object = {}, cloud: "gcp" | "aws" = "gcp", size = "small") =>
  parseStackConfig({
    cloud,
    size,
    region: "r",
    ...(cloud === "gcp"
      ? {
          gcp: {
            project: "p",
            controlPlane: { authorizedNetworks: [{ name: "office", cidr: "198.51.100.0/24" }] },
          },
        }
      : {
          aws: {
            accountId: "123456789012",
            adminPrincipalArn: "arn:aws:iam::123456789012:role/admin",
            endpointAccessCidrs: ["203.0.113.7/32"],
          },
          zones: size === "small" ? ["us-east-1a"] : ["us-east-1a", "us-east-1b", "us-east-1c"],
        }),
    ...extra,
  });

describe("buildClusterSpec", () => {
  it("resolves size pools", () => {
    const spec = buildClusterSpec("gcp-small", cfg());
    expect(spec.pools.map((p) => p.role)).toEqual(["system", "workers"]);
  });
  it("merges overrides on top of the profile", () => {
    const spec = buildClusterSpec(
      "gcp-small",
      cfg({ poolOverrides: { workers: { maxNodes: 5, bootDiskGiB: 200 } } }),
    );
    expect(spec.pools[1]).toMatchObject({ minNodes: 1, maxNodes: 5, bootDiskGiB: 200 });
    expect(spec.pools[0]).toMatchObject({ minNodes: 1, maxNodes: 1, bootDiskGiB: 100 });
  });
  it("rejects minNodes > maxNodes", () => {
    expect(() =>
      buildClusterSpec("s", cfg({ poolOverrides: { workers: { minNodes: 5, maxNodes: 2 } } })),
    ).toThrow(/minNodes 5 > maxNodes 2/);
  });
  it("rejects a system pool with minNodes 0", () => {
    expect(() =>
      buildClusterSpec("s", cfg({ poolOverrides: { system: { minNodes: 0 } } })),
    ).toThrow(/system pool needs minNodes >= 1/);
  });
  it("does not apply overrides to the spot pool", () => {
    const spec = buildClusterSpec(
      "s",
      cfg({ workerSpot: true, poolOverrides: { workers: { minNodes: 4 } } }, "aws", "large"),
    );
    expect(spec.pools[1]!.minNodes).toBe(4);
    expect(spec.pools[2]).toMatchObject({ spot: true, minNodes: 0 });
  });
  it("enforces the GCP c3-standard-4 floor", () => {
    const pools = poolsForSize("small", { workerSpot: false });
    pools[1] = { ...pools[1]!, vcpu: 2, memoryGiB: 8 };
    expect(() => validatePools("gcp", pools)).toThrow(/c3-standard-4 floor/);
    expect(() => validatePools("aws", pools)).not.toThrow();
  });
  it.each([
    ["gcp", "small"],
    ["gcp", "medium"],
    ["aws", "small"],
    ["aws", "medium"],
    ["aws", "large"],
  ] as const)("%s-%s resolves to machine types", (cloud, size) => {
    const spec = buildClusterSpec(`${cloud}-${size}`, cfg({}, cloud, size));
    for (const p of spec.pools) expect(getProvider(cloud).machineType(p)).toBeTruthy();
  });
});
