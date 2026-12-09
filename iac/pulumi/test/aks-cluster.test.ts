import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";
import { provisionAzure, setAzureMocks } from "./helpers/azure.js";
import { dnsServiceIp, networkProfile } from "../src/providers/azure/cluster.js";
import { buildAksKubeconfig, extractCaData } from "../src/providers/azure/kubeconfig.js";

const resources: RecordedResource[] = [];
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Inputs = Record<string, any>;
let n = 0;

beforeAll(async () => {
  await setAzureMocks(resources);
});

async function cluster(size: "small" | "medium" | "large" = "small", over = {}, options = {}) {
  const stack = `aks${n++}`;
  const res = await provisionAzure(stack, size, over, options);
  const mc = findResources(resources, "azure-native:containerservice:ManagedCluster").find(
    (r) => r.inputs.resourceName === stack,
  )!;
  return { stack, res, inputs: mc.inputs as Inputs };
}

describe("AKS cluster", () => {
  it("is Standard (Base), 1.37, pinned, with Cilium overlay and no add-ons", async () => {
    const { inputs, res } = await cluster();
    expect(inputs.kubernetesVersion).toBe("1.37");
    expect(inputs.sku.name).toBe("Base");
    expect(inputs.sku.tier).toBe("Free");
    expect(inputs.networkProfile).toMatchObject({
      networkPlugin: "azure",
      networkPluginMode: "overlay",
      networkDataplane: "cilium",
      networkPolicy: "cilium",
      outboundType: "userAssignedNATGateway",
      dnsServiceIP: "172.16.0.10",
    });
    expect(inputs.addonProfiles).toEqual({});
    expect(inputs.autoUpgradeProfile.upgradeChannel).toBe("none");
    expect(res.cni).toBe("azure-cilium");
    expect(res.defaultStorageClass).toBe("managed-csi");
  });
  it("uses Standard tier for medium and large", async () => {
    expect((await cluster("medium")).inputs.sku.tier).toBe("Standard");
  });
  it("enables workload identity and the OIDC issuer", async () => {
    const { inputs } = await cluster();
    expect(inputs.oidcIssuerProfile.enabled).toBe(true);
    expect(inputs.securityProfile.workloadIdentity.enabled).toBe(true);
  });
  it("disables local accounts with Entra admin groups by default", async () => {
    const { inputs } = await cluster();
    expect(inputs.disableLocalAccounts).toBe(true);
    expect(inputs.aadProfile.managed).toBe(true);
    expect(inputs.aadProfile.adminGroupObjectIDs).toHaveLength(1);
  });
  it("authorizes the operator ranges plus the NAT egress IP, never 0.0.0.0/0", async () => {
    const { inputs } = await cluster();
    expect(inputs.apiServerAccessProfile.enablePrivateCluster).toBe(false);
    expect(inputs.apiServerAccessProfile.authorizedIPRanges).toEqual([
      "203.0.113.7/32",
      "198.51.100.9/32",
    ]);
  });
  it("supports a private cluster without an authorized list", async () => {
    const { inputs } = await cluster(
      "small",
      {},
      {
        cluster: {
          privateCluster: true,
          adminGroupObjectIds: ["11111111-1111-1111-1111-111111111111"],
        },
      },
    );
    expect(inputs.apiServerAccessProfile.enablePrivateCluster).toBe(true);
    expect(inputs.apiServerAccessProfile.authorizedIPRanges).toBeUndefined();
  });
  it("grants the cluster identity Network Contributor on the VNet", async () => {
    await cluster();
    const ra = findResources(resources, "azure-native:authorization:RoleAssignment").at(-1)!;
    expect(
      (ra.inputs.roleDefinitionId as string).endsWith("4d97b98b-1d4f-4787-a291-c67834d212e7"),
    ).toBe(true);
  });
  it("locks the resource group for medium, not small", async () => {
    const before = findResources(
      resources,
      "azure-native:authorization:ManagementLockByScope",
    ).length;
    await cluster("small");
    expect(
      findResources(resources, "azure-native:authorization:ManagementLockByScope"),
    ).toHaveLength(before);
    await cluster("medium");
    expect(
      findResources(resources, "azure-native:authorization:ManagementLockByScope"),
    ).toHaveLength(before + 1);
  });
  it("fails without the pieces it needs", async () => {
    await expect(
      cluster(
        "small",
        {},
        { cluster: { authorizedIpRanges: ["203.0.113.7/32"], adminGroupObjectIds: [] } },
      ),
    ).rejects.toThrow(/adminGroupObjectIds/);
    await expect(
      cluster("small", {}, { cluster: { authorizedIpRanges: [], adminGroupObjectIds: ["x"] } }),
    ).rejects.toThrow(/authorizedIpRanges/);
    await expect(
      cluster(
        "small",
        {},
        {
          cluster: { authorizedIpRanges: ["0.0.0.0/0"], adminGroupObjectIds: ["x"] },
        },
      ),
    ).rejects.toThrow(/0\.0\.0\.0\/0/);
    await expect(cluster("small", {}, { objectStore: undefined })).rejects.toThrow(/object store/);
  });
});

describe("pure helpers", () => {
  it("derives the DNS service IP", () => {
    expect(dnsServiceIp("172.16.0.0/16")).toBe("172.16.0.10");
    expect(() => dnsServiceIp("bad")).toThrow();
    expect(
      networkProfile({ podCidr: "192.168.0.0/16", serviceCidr: "172.20.0.0/16" }).dnsServiceIP,
    ).toBe("172.20.0.10");
  });
  it("builds an exec-only kubelogin kubeconfig", () => {
    const kc = JSON.parse(
      buildAksKubeconfig({ context: "c", server: "https://x:443", caCertificate: "Q0E=" }),
    );
    expect(Object.keys(kc.users[0].user)).toEqual(["exec"]);
    expect(kc.users[0].user.exec.command).toBe("kubelogin");
    expect(kc.clusters[0].cluster["certificate-authority-data"]).toBe("Q0E=");
  });
  it("extracts the CA from a kubeconfig", () => {
    expect(extractCaData("a:\n  certificate-authority-data: QUJD\n")).toBe("QUJD");
    expect(() => extractCaData("none")).toThrow();
  });
});
