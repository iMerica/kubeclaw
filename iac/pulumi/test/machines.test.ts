import { describe, expect, it } from "vitest";
import { awsMachineType } from "../src/providers/aws/machines.js";
import { gcpMachineType } from "../src/providers/gcp/machines.js";
import { getProvider } from "../src/providers/registry.js";
import { poolsForSize } from "../src/sizes.js";
import type { CloudId, SizeName } from "../src/types.js";

describe("machine tables", () => {
  it("maps known shapes", () => {
    expect(gcpMachineType(4, 16)).toBe("c3-standard-4");
    expect(gcpMachineType(8, 32)).toBe("c3-standard-8");
    expect(awsMachineType(4, 16)).toBe("m7i.xlarge");
    expect(awsMachineType(8, 32)).toBe("m7i.2xlarge");
    expect(awsMachineType(16, 64)).toBe("m7i.4xlarge");
  });
  it("throws on unmapped shapes", () => {
    expect(() => gcpMachineType(2, 8)).toThrow(/no GCP machine type/);
    expect(() => awsMachineType(5, 16)).toThrow(/no AWS machine type/);
  });
  it("maps GCP 16/64 to c3d-standard-16", () => {
    expect(gcpMachineType(16, 64)).toBe("c3d-standard-16");
  });
  const cases: Array<[CloudId, SizeName]> = [
    ["gcp", "small"],
    ["gcp", "medium"],
    ["gcp", "large"],
    ["aws", "small"],
    ["aws", "medium"],
    ["aws", "large"],
  ];
  it.each(cases)("%s-%s resolves every pool", (cloud, size) => {
    for (const p of poolsForSize(size, { workerSpot: size === "large" })) {
      expect(getProvider(cloud).machineType(p)).toMatch(/^[a-z0-9]+[.-]/);
    }
  });
});
