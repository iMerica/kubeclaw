import { describe, expect, it } from "vitest";
import { parseStackConfig } from "../src/config.js";
import { buildClusterSpec } from "../src/spec.js";

describe("buildClusterSpec", () => {
  it("is stubbed until Phase 1.3", () => {
    const cfg = parseStackConfig({
      cloud: "gcp",
      size: "small",
      region: "r",
      gcp: { project: "p" },
    });
    expect(() => buildClusterSpec("gcp-small", cfg)).toThrow(/Phase 1\.3/);
  });
});
