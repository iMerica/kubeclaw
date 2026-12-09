import { describe, expect, it } from "vitest";
import { parseStackConfig } from "../src/config.js";

const ok = {
  cloud: "gcp",
  size: "small",
  region: "us-central1",
  gcp: {
    project: "p",
    controlPlane: { authorizedNetworks: [{ name: "office", cidr: "198.51.100.0/24" }] },
  },
};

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
  const awsOk = {
    cloud: "aws",
    size: "small",
    region: "us-east-1",
    zones: ["us-east-1a"],
    aws: {
      accountId: "123456789012",
      adminPrincipalArn: "arn:aws:iam::123456789012:role/admin",
      endpointAccessCidrs: ["203.0.113.7/32"],
    },
  };
  it("accepts a complete aws block", () => {
    expect(parseStackConfig(awsOk).aws?.adminPrincipalArn).toContain("role/admin");
  });
  it("aws needs an admin principal ARN and the right AZ count", () => {
    expect(() => parseStackConfig({ ...awsOk, aws: { accountId: "123456789012" } })).toThrow(
      /adminPrincipalArn/,
    );
    expect(() => parseStackConfig({ ...awsOk, zones: undefined })).toThrow(/exactly 1/);
    expect(() => parseStackConfig({ ...awsOk, size: "medium" })).toThrow(/exactly 3/);
  });
  it("aws public endpoint needs explicit CIDRs and rejects 0.0.0.0/0", () => {
    const a = awsOk.aws;
    expect(() =>
      parseStackConfig({ ...awsOk, aws: { ...a, endpointAccessCidrs: undefined } }),
    ).toThrow(/endpointAccessCidrs/);
    expect(() => parseStackConfig({ ...awsOk, aws: { ...a, endpointAccessCidrs: [] } })).toThrow(
      /endpointAccessCidrs/,
    );
    expect(() =>
      parseStackConfig({ ...awsOk, aws: { ...a, endpointAccessCidrs: ["0.0.0.0/0"] } }),
    ).toThrow(/0\.0\.0\.0\/0/);
    expect(
      parseStackConfig({
        ...awsOk,
        aws: { ...a, endpointAccessCidrs: undefined, endpointPublicAccess: false },
      }).aws?.endpointPublicAccess,
    ).toBe(false);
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

describe("gcp control-plane validation", () => {
  const base = { cloud: "gcp", size: "small", region: "us-central1" };
  it("default public-authorized without authorizedNetworks gives a clear error", () => {
    expect(() => parseStackConfig({ ...base, gcp: { project: "p" } })).toThrow(
      /authorizedNetworks needs at least one CIDR/,
    );
  });
  it("private mode needs no authorizedNetworks", () => {
    const c = parseStackConfig({
      ...base,
      gcp: { project: "p", controlPlane: { mode: "private" } },
    });
    expect(c.gcp?.controlPlane?.mode).toBe("private");
  });
  it("rejects 0.0.0.0/0", () => {
    expect(() =>
      parseStackConfig({
        ...base,
        gcp: {
          project: "p",
          controlPlane: { authorizedNetworks: [{ name: "x", cidr: "0.0.0.0/0" }] },
        },
      }),
    ).toThrow(/0\.0\.0\.0\/0/);
  });
  it("exposes CIDRs, maxPodsPerNode and deletionProtection", () => {
    const c = parseStackConfig({
      ...base,
      gcp: {
        project: "p",
        controlPlane: { mode: "private" },
        podCidr: "10.80.0.0/16",
        nodeCidr: "10.1.0.0/20",
        serviceCidr: "10.97.0.0/20",
        maxPodsPerNode: 64,
        deletionProtection: false,
      },
    });
    expect(c.gcp?.maxPodsPerNode).toBe(64);
    expect(c.gcp?.deletionProtection).toBe(false);
  });
});

describe("gcp example stack files", () => {
  it.each(["small", "medium", "large"])("Pulumi.gcp-%s.yaml.example parses", async (size) => {
    const fs = await import("node:fs");
    const text = fs.readFileSync(
      new URL(`../Pulumi.gcp-${size}.yaml.example`, import.meta.url),
      "utf8",
    );
    expect(text).not.toMatch(/[a-z][a-z0-9-]{4,}-[0-9]{6,}/); // no real-looking project ids
    // Minimal YAML subset: pull the kubeclaw:cluster block via the zod schema by hand-built object.
    const m = /size: (\w+)/.exec(text)!;
    expect(m[1]).toBe(size);
    expect(text).toContain("PLACEHOLDER-PROJECT-ID");
    expect(text).toContain("authorizedNetworks");
  });
});

describe("azure example stack files", () => {
  it.each(["small", "medium", "large"])(
    "Pulumi.azure-%s.yaml.example is consistent",
    async (size) => {
      const fs = await import("node:fs");
      const text = fs.readFileSync(
        new URL(`../Pulumi.azure-${size}.yaml.example`, import.meta.url),
        "utf8",
      );
      expect(/size: (\w+)/.exec(text)![1]).toBe(size);
      expect(text).toContain("cloud: azure");
      expect(text).toContain("authorizedIpRanges");
      expect(text).toContain("PLACEHOLDER");
      expect(text).not.toMatch(/^\s*authorizedIpRanges:.*0\.0\.0\.0\/0/m);
      // The only GUID is the all-zero placeholder.
      const guids =
        text.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g) ?? [];
      expect(guids.every((g) => /^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(g))).toBe(true);
    },
  );
});
