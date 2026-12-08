import { describe, expect, it } from "vitest";
import { policies } from "../policy/policies/index.js";
import { runResourcePolicy, runStackPolicy, type FakeResource } from "../policy/testing.js";
import { expectNoResourceMatching, findResources } from "./helpers/assertions.js";
import { runProgram } from "./helpers/mocks.js";

const sizes = ["small", "medium", "large"] as const;
const authorized = { authorizedNetworks: [{ name: "office", cidr: "198.51.100.0/24" }] };

function gcpConfig(size: (typeof sizes)[number]) {
  return {
    cloud: "gcp",
    size,
    region: "us-central1",
    gcp: { project: "p", controlPlane: authorized },
  };
}

/** Runs every policy in the pack against the recorded resources. Returns violations. */
function policyViolations(resources: { type: string; name: string; inputs: object }[]): string[] {
  const fakes: FakeResource[] = resources.map((r) => ({
    type: r.type,
    name: r.name,
    props: r.inputs as Record<string, unknown>,
  }));
  const out: string[] = [];
  for (const p of policies) {
    if ("validateStack" in p) {
      out.push(...runStackPolicy(p as never, fakes).map((m) => `${p.name}: ${m}`));
    } else {
      out.push(...runResourcePolicy(p as never, fakes).map((m) => `${p.name}: ${m}`));
    }
  }
  return out;
}

describe.each(sizes)("program builds for gcp-%s with the real provider", (size) => {
  it("wires cluster, baseline and handoff, and passes the policy pack", async () => {
    const stack = `gcp-${size}`;
    const { resources, outputs } = await runProgram(gcpConfig(size), { stack, real: ["gcp"] });
    expect(findResources(resources, "gcp:container/cluster:Cluster")).toHaveLength(1);
    expect(findResources(resources, "kubeclaw:baseline:Handoff")).toHaveLength(1);
    expect(findResources(resources, "kubernetes:storage.k8s.io/v1:StorageClass")).toHaveLength(1);
    expect(findResources(resources, "kubernetes:storage.k8s.io/v1:StorageClassPatch")).toHaveLength(
      1,
    );
    const demote = findResources(resources, "kubernetes:storage.k8s.io/v1:StorageClassPatch")[0]!;
    expect((demote.inputs.metadata as { name: string }).name).toBe("standard");

    expect(outputs.clusterName).toBe(stack);
    expect(outputs.defaultStorageClass).toBe("standard-rwo");
    const handoff = outputs.handoff as {
      cloud: string;
      cni: string;
      sizeProfile: string;
      kubeconfig: { context: string; authPlugin: string };
    };
    expect(handoff.cloud).toBe("gcp");
    expect(handoff.cni).toBe("dataplane-v2");
    expect(handoff.sizeProfile).toBe(size);
    expect(handoff.kubeconfig.authPlugin).toBe("gke-gcloud-auth-plugin");
    const kc = JSON.parse(outputs.kubeconfig as string);
    expect(kc.users[0].user.exec.command).toBe("gke-gcloud-auth-plugin");
    expect(Object.keys(kc.users[0].user)).toEqual(["exec"]);

    expect(policyViolations(resources)).toEqual([]);
  });
});

describe.each(["aws"] as const)("program builds for %s (still stubbed)", (cloud) => {
  it.each(sizes)("%s: registers only the root component", async (size) => {
    const { resources, outputs } = await runProgram(
      {
        cloud,
        size,
        region: "us-east-1",
        zones: size === "small" ? ["us-east-1a"] : ["us-east-1a", "us-east-1b", "us-east-1c"],
        aws: {
          accountId: "123456789012",
          adminPrincipalArn: "arn:aws:iam::123456789012:role/admin",
        },
      },
      { stack: `${cloud}-${size}` },
    );
    expect(findResources(resources, "kubeclaw:cluster:Cluster")).toHaveLength(1);
    expectNoResourceMatching(
      resources,
      (r) => !r.type.startsWith("kubeclaw:") && !r.type.startsWith("pulumi:"),
    );
    expect(outputs.clusterName).toBe(`${cloud}-${size}-cluster`);
  });
});

describe("invalid config", () => {
  it("fails fast", async () => {
    await expect(runProgram({ cloud: "gcp", size: "small", region: "x" })).rejects.toThrow(
      /gcp.project is required/,
    );
  });
  it("gcp default control plane without authorizedNetworks is a clear validation error", async () => {
    await expect(
      runProgram({ cloud: "gcp", size: "small", region: "x", gcp: { project: "p" } }),
    ).rejects.toThrow(/authorizedNetworks needs at least one CIDR/);
  });
});
