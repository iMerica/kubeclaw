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

describe("local pseudo-provider", () => {
  it("needs its config block", () => {
    expect(() => getProvider("local")).toThrow(/local/);
  });
  it("is returned for cloud=local only", () => {
    const p = getProvider("local", {
      kubeconfig: "/tmp/x",
      context: "kind-x",
      clusterName: "x",
      storageClass: "kubeclaw-local",
      storageProvisioner: "rancher.io/local-path",
      demoteDefaults: ["standard"],
      s3Endpoint: "https://s3.local.invalid:9000",
      bucket: "b",
      region: "us-east-1",
      caBundlePem: "#",
    });
    expect(p.id).toBe("local");
    expect(p.machineType({} as never)).toBe("kind-node");
  });
});
