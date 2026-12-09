/**
 * Azure leg of the 9-combo matrix (gcp, aws, azure x small, medium, large; the gcp and aws legs are in
 * matrix.test.ts). Azure provisions directly through the provider with a stub object-store factory, because the
 * real one arrives in Phase 6.3. Every recorded resource is run through the whole policy pack.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { policies } from "../policy/policies/index.js";
import { runResourcePolicy, runStackPolicy, type FakeResource } from "../policy/testing.js";
import { findResources } from "./helpers/assertions.js";
import { provisionAzure, setAzureMocks } from "./helpers/azure.js";
import { runProgram, type RecordedResource } from "./helpers/mocks.js";

const sizes = ["small", "medium", "large"] as const;
const resources: RecordedResource[] = [];

function policyViolations(rs: RecordedResource[]): string[] {
  const fakes: FakeResource[] = rs.map((r) => ({
    type: r.type,
    name: r.name,
    props: r.inputs as Record<string, unknown>,
  }));
  const out: string[] = [];
  for (const p of policies) {
    const msgs =
      "validateStack" in p
        ? runStackPolicy(p as never, fakes)
        : runResourcePolicy(p as never, fakes);
    out.push(...msgs.map((m) => `${p.name}: ${m}`));
  }
  return out;
}

describe.each(sizes)("azure-%s with the real provider", (size) => {
  beforeAll(async () => {
    resources.length = 0;
    await setAzureMocks(resources);
  });
  it("provisions network, AKS and pools, and passes the policy pack", async () => {
    const stack = `azure-${size}`;
    const res = await provisionAzure(stack, size, {}, {});
    expect(findResources(resources, "azure-native:containerservice:ManagedCluster")).toHaveLength(
      1,
    );
    expect(
      findResources(resources, "azure-native:containerservice:AgentPool").length,
    ).toBeGreaterThanOrEqual(1);
    expect(findResources(resources, "azure-native:network:NatGateway")).toHaveLength(1);
    expect(findResources(resources, "azure-native:network:VirtualNetwork")).toHaveLength(1);
    const kc = JSON.parse(await new Promise<string>((r) => res.kubeconfig.apply(r)));
    expect(kc.users[0].user.exec.command).toBe("kubelogin");
    expect(Object.keys(kc.users[0].user)).toEqual(["exec"]);
    expect(kc.clusters[0].cluster.server).toBe(`https://${stack}.hcp.eastus2.azmk8s.io:443`);
    expect(kc.clusters[0].cluster["certificate-authority-data"]).toBe("Q0FEQVRB");
    expect(policyViolations(resources)).toEqual([]);
  });
});

describe("azure program entrypoint", () => {
  it("fails clearly until the object store lands (6.3)", async () => {
    await expect(
      runProgram(
        {
          cloud: "azure",
          size: "small",
          region: "eastus2",
          zones: ["1"],
          azure: {
            subscriptionId: "00000000-0000-0000-0000-000000000000",
            authorizedIpRanges: ["203.0.113.7/32"],
            adminGroupObjectIds: ["11111111-1111-1111-1111-111111111111"],
          },
        },
        { stack: "azure-small", real: ["azure"] },
      ),
    ).rejects.toThrow(/object store is not wired/);
  });
});
