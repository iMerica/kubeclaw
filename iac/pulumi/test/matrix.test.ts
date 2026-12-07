import { describe, expect, it } from "vitest";
import { expectNoResourceMatching, findResources } from "./helpers/assertions.js";
import { runProgram } from "./helpers/mocks.js";

const clouds = ["gcp", "aws"] as const;
const sizes = ["small", "medium", "large"] as const;

function configFor(cloud: (typeof clouds)[number], size: (typeof sizes)[number]) {
  return {
    cloud,
    size,
    region: cloud === "gcp" ? "us-central1" : "us-east-1",
    ...(cloud === "gcp" ? { gcp: { project: "p" } } : { aws: { accountId: "123456789012" } }),
  };
}

describe.each(clouds.flatMap((c) => sizes.map((s) => [c, s] as const)))(
  "program builds for %s-%s",
  (cloud, size) => {
    it("registers only the root component and exports handoff outputs", async () => {
      const { resources, outputs } = await runProgram(configFor(cloud, size), {
        stack: `${cloud}-${size}`,
      });
      expect(findResources(resources, "kubeclaw:cluster:Cluster")).toHaveLength(1);
      expectNoResourceMatching(
        resources,
        (r) => !r.type.startsWith("kubeclaw:") && !r.type.startsWith("pulumi:"),
      );
      expect(outputs.clusterName).toBe(`${cloud}-${size}-cluster`);
      expect(outputs.defaultStorageClass).toBe("stub-default");
    });
  },
);

describe("invalid config", () => {
  it("fails fast", async () => {
    await expect(runProgram({ cloud: "gcp", size: "small", region: "x" })).rejects.toThrow(
      /gcp.project is required/,
    );
  });
});
