import { describe, expect, it } from "vitest";
import { getProvider } from "../src/providers/registry.js";

describe("getProvider", () => {
  it("returns gcp and aws stubs", () => {
    expect(getProvider("gcp").id).toBe("gcp");
    expect(getProvider("aws").id).toBe("aws");
  });
  it("azure is planned for Wave 6", () => {
    expect(() => getProvider("azure")).toThrow(/Wave 6/);
  });
});
