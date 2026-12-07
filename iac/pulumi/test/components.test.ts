import { describe, expect, it } from "vitest";
import { componentType } from "../src/components.js";

describe("componentType", () => {
  it("builds kubeclaw:<area>:<Name>", () => {
    expect(componentType("cluster", "Cluster")).toBe("kubeclaw:cluster:Cluster");
  });
  it("rejects non-PascalCase names", () => {
    expect(() => componentType("network", "vpc")).toThrow(/PascalCase/);
  });
});
