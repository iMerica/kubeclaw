import { describe, expect, it } from "vitest";
import { parseStackConfig } from "../src/config.js";
import { buildClusterSpec } from "../src/spec.js";

const gcp = (extra: object = {}) =>
  parseStackConfig({ cloud: "gcp", size: "small", region: "r", gcp: { project: "p" }, ...extra });

describe("buildClusterSpec", () => {
  it("resolves size pools", () => {
    const spec = buildClusterSpec("gcp-small", gcp());
    expect(spec.pools.map((p) => p.role)).toEqual(["system", "workers"]);
  });
});
