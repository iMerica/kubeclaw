import { describe, expect, it } from "vitest";
import { parseStackConfig } from "../src/config.js";

const ok = { cloud: "gcp", size: "small", region: "us-central1", gcp: { project: "p" } };

describe("parseStackConfig", () => {
  it("accepts a valid config and applies defaults", () => {
    const c = parseStackConfig(ok);
    expect(c.k8sVersion).toBe("1.37");
    expect(c.workerSpot).toBe(false);
  });
  it("rejects unknown cloud", () => {
    expect(() => parseStackConfig({ ...ok, cloud: "oracle" })).toThrow(/cloud must be one of/);
  });
  it("rejects bad size", () => {
    expect(() => parseStackConfig({ ...ok, size: "huge" })).toThrow(/size must be one of/);
  });
  it("rejects k8sVersion below 1.34", () => {
    expect(() => parseStackConfig({ ...ok, k8sVersion: "1.33" })).toThrow(/>= 1\.34/);
  });
  it("requires the cloud block", () => {
    expect(() => parseStackConfig({ cloud: "aws", size: "small", region: "us-east-1" })).toThrow(
      /aws\.accountId/,
    );
  });
  it("rejects spot outside large", () => {
    expect(() => parseStackConfig({ ...ok, workerSpot: true })).toThrow(/workerSpot/);
  });
});

describe("cloud=local", () => {
  it("requires the local block", () => {
    expect(() => parseStackConfig({ cloud: "local", size: "small", region: "local" })).toThrow(
      /local\.kubeconfig/,
    );
  });
  it("accepts a minimal local block with defaults", () => {
    const c = parseStackConfig({
      cloud: "local",
      size: "small",
      region: "local",
      local: { kubeconfig: "/tmp/k", context: "kind-x" },
    });
    expect(c.local?.storageClass).toBe("kubeclaw-local");
    expect(c.local?.demoteDefaults).toEqual(["standard"]);
  });
});
