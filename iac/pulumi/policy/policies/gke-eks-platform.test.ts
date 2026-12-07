import { describe, expect, it } from "vitest";
import { eksNoFargate } from "./eks-no-fargate.js";
import { gkeStandardOnly } from "./gke-standard-only.js";
import { runResourcePolicy } from "../testing.js";

const GKE = "gcp:container/cluster:Cluster";

describe("gke-standard-only", () => {
  it("passes a Standard cluster", () => {
    expect(
      runResourcePolicy(gkeStandardOnly, [{ type: GKE, props: { enableAutopilot: false } }]),
    ).toEqual([]);
    expect(runResourcePolicy(gkeStandardOnly, [{ type: GKE, props: {} }])).toEqual([]);
  });
  it("rejects Autopilot", () => {
    expect(
      runResourcePolicy(gkeStandardOnly, [{ type: GKE, props: { enableAutopilot: true } }]),
    ).toHaveLength(1);
  });
});

describe("eks-no-fargate", () => {
  it("passes a node group", () => {
    expect(
      runResourcePolicy(eksNoFargate, [{ type: "aws:eks/nodeGroup:NodeGroup", props: {} }]),
    ).toEqual([]);
  });
  it("rejects a Fargate profile", () => {
    expect(
      runResourcePolicy(eksNoFargate, [
        { type: "aws:eks/fargateProfile:FargateProfile", props: {} },
      ]),
    ).toHaveLength(1);
  });
});
