import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";
import {
  assertDisjointRanges,
  cidrsOverlap,
  nodeSubnetCidr,
} from "../src/providers/azure/network.js";
import { azureMachineType, azureOsDiskGiB } from "../src/providers/azure/machines.js";
import { parseStackConfig } from "../src/config.js";

const resources: RecordedResource[] = [];
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Inputs = Record<string, any>;

beforeAll(async () => {
  await pulumi.runtime.setMocks(
    {
      newResource(args) {
        resources.push({ type: args.type, name: args.name, inputs: args.inputs });
        const state: Record<string, unknown> = { ...args.inputs };
        if (args.type === "azure-native:network:PublicIPAddress") state.ipAddress = "198.51.100.9";
        return { id: `${args.name}-id`, state };
      },
      call: (args) => args.inputs,
    },
    "kubeclaw-cluster",
    "test",
    false,
  );
});

describe("azure helpers", () => {
  it("maps machines and never rounds", () => {
    expect(azureMachineType(4, 16)).toBe("Standard_D4s_v5");
    expect(azureMachineType(8, 32)).toBe("Standard_D8s_v5");
    expect(azureMachineType(16, 64)).toBe("Standard_D16s_v5");
    expect(() => azureMachineType(6, 24)).toThrow(/no Azure machine type/);
  });
  it("floors the OS disk at 128 GiB", () => {
    expect(azureOsDiskGiB(100)).toBe(128);
    expect(azureOsDiskGiB(256)).toBe(256);
  });
  it("detects overlapping ranges", () => {
    expect(cidrsOverlap("10.0.0.0/16", "10.0.4.0/22")).toBe(true);
    expect(cidrsOverlap("10.0.0.0/16", "192.168.0.0/16")).toBe(false);
    expect(() =>
      assertDisjointRanges({ vnetCidr: "10.0.0.0/16", serviceCidr: "10.0.200.0/24" }),
    ).toThrow(/overlaps/);
    expect(nodeSubnetCidr("10.7.0.0/16")).toBe("10.7.0.0/22");
    expect(() => nodeSubnetCidr("10.0.0.0/20")).toThrow(/\/16/);
  });
});

describe("azure config", () => {
  const base = {
    cloud: "azure",
    size: "small",
    region: "eastus2",
    zones: ["1"],
    azure: {
      subscriptionId: "00000000-0000-0000-0000-000000000000",
      authorizedIpRanges: ["203.0.113.7/32"],
      adminGroupObjectIds: ["11111111-1111-1111-1111-111111111111"],
    },
  };
  it("accepts a valid azure config", () => {
    expect(parseStackConfig(base).azure?.disableLocalAccounts).toBe(true);
  });
  it("rejects 0.0.0.0/0, missing ranges, missing admin group and wrong zone count", () => {
    const bad = (azure: object, extra: object = {}) =>
      parseStackConfig({ ...base, ...extra, azure: { ...base.azure, ...azure } });
    expect(() => bad({ authorizedIpRanges: ["0.0.0.0/0"] })).toThrow(/0\.0\.0\.0\/0/);
    expect(() => bad({ authorizedIpRanges: [] })).toThrow(/authorizedIpRanges/);
    expect(() => bad({ adminGroupObjectIds: [] })).toThrow(/adminGroupObjectIds/);
    expect(() => bad({}, { zones: ["1", "2"] })).toThrow(/exactly 1/);
    expect(() => bad({}, { zones: ["4"] })).toThrow(/"1", "2" or "3"/);
    expect(() => bad({ authorizedIpRanges: [], privateCluster: true })).not.toThrow();
    expect(() => bad({ adminGroupObjectIds: [], disableLocalAccounts: false })).not.toThrow();
  });
});

describe("AzureNetwork", () => {
  it("creates RG, VNet, node subnet on a NAT gateway, with no default outbound", async () => {
    const { AzureNetwork } = await import("../src/providers/azure/network.js");
    const net = new AzureNetwork("az1", {
      location: "eastus2",
      resourceGroupName: "kubeclaw-az1",
      tags: { env: "t" },
    });
    const ip = await new Promise<string>((r) => net.natIpAddress.apply(r));
    expect(ip).toBe("198.51.100.9");
    await new Promise((r) => net.nodeSubnet.id.apply(r));
    const subnet = findResources(resources, "azure-native:network:Subnet")[0]!.inputs as Inputs;
    expect(subnet.addressPrefix).toBe("10.0.0.0/22");
    expect(subnet.defaultOutboundAccess).toBe(false);
    expect(subnet.natGateway.id).toBeDefined();
    const pip = findResources(resources, "azure-native:network:PublicIPAddress")[0]!
      .inputs as Inputs;
    expect(pip.sku.name).toBe("Standard");
    expect(pip.publicIPAllocationMethod).toBe("Static");
    expect(findResources(resources, "azure-native:resources:ResourceGroup")).toHaveLength(1);
    expect(
      findResources(resources, "azure-native:network:VirtualNetwork")[0]!.inputs,
    ).toMatchObject({
      addressSpace: { addressPrefixes: ["10.0.0.0/16"] },
    });
  });
  it("rejects overlapping custom ranges", async () => {
    const { AzureNetwork } = await import("../src/providers/azure/network.js");
    expect(
      () =>
        new AzureNetwork("az2", {
          location: "eastus2",
          resourceGroupName: "kubeclaw-az2",
          podCidr: "10.0.0.0/16",
        }),
    ).toThrow(/overlaps/);
  });
});
