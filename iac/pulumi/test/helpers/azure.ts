import * as pulumi from "@pulumi/pulumi";
import type { RecordedResource } from "./mocks.js";
import { extraMockState, mockCall } from "./mocks.js";
import type { StackConfig } from "../../src/config.js";
import type { AzureProviderOptions } from "../../src/providers/azure/index.js";
import { buildClusterSpec } from "../../src/spec.js";
import type { ClusterResult, ObjectStoreResult } from "../../src/types.js";

export const SUB = "00000000-0000-0000-0000-000000000000";
export const ADMIN_GROUP = "11111111-1111-1111-1111-111111111111";

export const stubObjectStore = (): ObjectStoreResult => ({
  endpoint: pulumi.output("https://s3.stub.invalid"),
  bucket: pulumi.output("stub"),
  region: pulumi.output("eastus2"),
  pathStyle: true,
  credentials: pulumi.secret<Record<string, string>>({ accessKey: "a", secretKey: "b" }),
});

export async function setAzureMocks(resources: RecordedResource[]): Promise<void> {
  await pulumi.runtime.setMocks(
    {
      newResource(args) {
        resources.push({ type: args.type, name: args.name, inputs: args.inputs });
        const state: Record<string, unknown> = {
          ...args.inputs,
          ...extraMockState(args.type, args.name, args.inputs),
        };
        if (args.type === "azure-native:network:PublicIPAddress") state.ipAddress = "198.51.100.9";
        if (args.type === "azure-native:containerservice:ManagedCluster") {
          state.fqdn = `${String(args.inputs["dnsPrefix"])}.hcp.eastus2.azmk8s.io`;
          state.privateFQDN = `${String(args.inputs["dnsPrefix"])}.privatelink.eastus2.azmk8s.io`;
          state.oidcIssuerProfile = { enabled: true, issuerURL: "https://oidc.example/issuer/" };
        }
        if (args.type === "azure-native:managedidentity:UserAssignedIdentity") {
          state.principalId = "22222222-2222-2222-2222-222222222222";
          state.clientId = "33333333-3333-3333-3333-333333333333";
        }
        return { id: `${args.name}-id`, state };
      },
      call: (args) => mockCall(args),
    },
    "kubeclaw-cluster",
    "test",
    false,
  );
}

export function azureStackConfig(
  size: "small" | "medium" | "large",
  over: Partial<StackConfig> = {},
): StackConfig {
  return {
    cloud: "azure",
    size,
    region: "eastus2",
    zones: size === "small" ? ["1"] : ["1", "2", "3"],
    k8sVersion: "1.37",
    workerSpot: false,
    tags: {},
    ...over,
  } as StackConfig;
}

export const azureOptions = (over: Partial<AzureProviderOptions> = {}): AzureProviderOptions => ({
  subscriptionId: SUB,
  cluster: {
    authorizedIpRanges: ["203.0.113.7/32"],
    adminGroupObjectIds: [ADMIN_GROUP],
  },
  objectStore: stubObjectStore,
  ...over,
});

/** Provisions a full azure stack under mocks and waits for every resource to register. */
export async function provisionAzure(
  stack: string,
  size: "small" | "medium" | "large",
  over: Partial<StackConfig> = {},
  options: Partial<AzureProviderOptions> = {},
): Promise<ClusterResult> {
  const { createAzureProvider } = await import("../../src/providers/azure/index.js");
  const spec = buildClusterSpec(stack, azureStackConfig(size, over));
  const provider = createAzureProvider(azureOptions(options));
  const res = provider.provision(spec);
  await new Promise((r) => res.clusterName.apply(r));
  await new Promise((r) => res.kubeconfig.apply(r));
  // The default object store registers many children (account, tls, k8s workloads): wait for them.
  const gw = provider.s3proxy();
  if (gw) {
    await Promise.all(
      [gw.deployment, gw.service, gw.blob.lifecycle, gw.blob.identity, gw.blob.container].map(
        (r) => new Promise((ok) => r.urn.apply(ok)),
      ),
    );
    await new Promise((r) => res.objectStore.bucket.apply(r));
    await new Promise((r) => res.objectStore.credentials.apply(r));
    // Component registerOutputs calls are fire-and-forget: let them land before the next test resets mocks.
    await new Promise((r) => setTimeout(r, 100));
  }
  // Let child resources that wait on provider dependencies register.
  await pulumi.runtime.disconnect();
  return res;
}
