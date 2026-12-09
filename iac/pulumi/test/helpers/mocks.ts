import * as pulumi from "@pulumi/pulumi";
import { vi } from "vitest";
import type { CloudId, CloudProvider, ClusterResult } from "../../src/types.js";

export interface RecordedResource {
  type: string;
  name: string;
  inputs: Record<string, unknown>;
}

export interface RunResult {
  resources: RecordedResource[];
  /** Exported stack outputs, resolved. */
  outputs: Record<string, unknown>;
}

export interface RunOptions {
  stack?: string;
  /** Override the stub provider for a cloud (for provider tests). */
  providers?: Partial<Record<CloudId, CloudProvider>>;
  /** Use the real provider registry for these clouds (still under mocks). */
  real?: CloudId[];
}

/** Deterministic stub provider: registers no cloud resources. */
export function stubProvider(id: CloudId): CloudProvider {
  return {
    id,
    machineType: (pool) => `stub-${pool.vcpu}x${pool.memoryGiB}`,
    provision(spec): ClusterResult {
      return {
        clusterName: pulumi.output(`${spec.stack}-cluster`),
        kubeconfig: pulumi.secret("stub-kubeconfig"),
        k8sProvider: {} as ClusterResult["k8sProvider"],
        cni: id === "gcp" ? "dataplane-v2" : "vpc-cni-strict",
        defaultStorageClass: "stub-default",
        objectStore: {
          endpoint: pulumi.output("https://stub.example.com"),
          bucket: pulumi.output("stub-bucket"),
          region: pulumi.output(spec.region),
          pathStyle: true,
          credentials: pulumi.secret<Record<string, string>>({ accessKey: "a", secretKey: "b" }),
        },
      };
    },
  };
}

/**
 * Loads src/index.ts under Pulumi mocks with the given `kubeclaw:cluster` config
 * and stub providers. Returns every registered resource and the stack outputs.
 * No network, no credentials.
 */
export async function runProgram(
  config: Record<string, unknown>,
  opts: RunOptions = {},
): Promise<RunResult> {
  const stack = opts.stack ?? "test";
  const resources: RecordedResource[] = [];
  await pulumi.runtime.setMocks(
    {
      newResource(args) {
        resources.push({ type: args.type, name: args.name, inputs: args.inputs });
        const state: Record<string, unknown> = {
          ...args.inputs,
          ...extraMockState(args.type, args.name, args.inputs),
        };
        if (args.type === "gcp:container/cluster:Cluster") {
          state.endpoint = "203.0.113.10";
          state.masterAuth = { clusterCaCertificate: "Q0FEQVRB" };
        }
        if (args.type === "aws:eks/cluster:Cluster") {
          state.endpoint = "https://ABCDEF.gr7.us-east-1.eks.amazonaws.com";
          state.certificateAuthority = { data: "Q0FEQVRB" };
        }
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
        if (args.type === "aws:s3/bucketV2:BucketV2")
          state.arn = `arn:aws:s3:::${String(args.inputs["bucket"])}`;
        if (args.type === "aws:iam/accessKey:AccessKey") state.secret = "mock-secret";
        return { id: `${args.name}-id`, state };
      },
      call(args) {
        return mockCall(args);
      },
    },
    "kubeclaw-cluster",
    stack,
    false,
  );
  pulumi.runtime.setAllConfig({ "kubeclaw:cluster": JSON.stringify(config) });

  vi.resetModules();
  const real = opts.real ?? [];
  if (real.length === 0) {
    vi.doMock("../../src/providers/registry.js", () => ({
      getProvider: (cloud: CloudId) => opts.providers?.[cloud] ?? stubProvider(cloud),
    }));
  } else {
    const actual = await vi.importActual<typeof import("../../src/providers/registry.js")>(
      "../../src/providers/registry.js",
    );
    vi.doMock("../../src/providers/registry.js", () => ({
      getProvider: (cloud: CloudId, ...rest: unknown[]) =>
        real.includes(cloud)
          ? (actual.getProvider as (...a: unknown[]) => CloudProvider)(cloud, ...rest)
          : (opts.providers?.[cloud] ?? stubProvider(cloud)),
    }));
  }
  const mod = (await import("../../src/index.js")) as Record<string, unknown>;
  vi.doUnmock("../../src/providers/registry.js");

  const outputs: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(mod)) {
    const o = pulumi.output(v as pulumi.Input<unknown>) as pulumi.Output<unknown>;
    outputs[k] = await new Promise<unknown>((resolve) => o.apply(resolve));
  }
  // Let in-flight registrations (children waiting on provider deps) settle before the next test resets mocks.
  await pulumi.runtime.disconnect();
  return { resources, outputs };
}

/** Fake AKS user kubeconfig (base64 of a minimal document); CA is the base64 text "CADATA". */
export const FAKE_AKS_KUBECONFIG_B64 = Buffer.from(
  "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: Q0FEQVRB\n    server: https://x\n  name: x\n",
).toString("base64");

/** Extra computed state for resources the object-store modules read outputs from (random, tls, azure ids). */
export function extraMockState(
  type: string,
  name: string,
  inputs: Record<string, unknown> = {},
): Record<string, unknown> {
  switch (type) {
    case "azure-native:storage:StorageAccount":
      return { name: inputs["accountName"] };
    case "azure-native:storage:BlobContainer":
      return { name: inputs["containerName"] };
    case "azure-native:managedidentity:UserAssignedIdentity":
      return { name: `${name}-uai` };
    case "random:index/randomString:RandomString":
      return { result: name.includes("access-key") ? "AKIAMOCKACCESSKEY0001" : "abc123" };
    case "random:index/randomPassword:RandomPassword":
      return { result: `mock-password-${name}` };
    case "tls:index/privateKey:PrivateKey":
      return { privateKeyPem: `-----BEGIN PRIVATE KEY-----\n${name}\n-----END PRIVATE KEY-----\n` };
    case "tls:index/selfSignedCert:SelfSignedCert":
    case "tls:index/locallySignedCert:LocallySignedCert":
      return { certPem: `-----BEGIN CERTIFICATE-----\n${name}\n-----END CERTIFICATE-----\n` };
    case "tls:index/certRequest:CertRequest":
      return {
        certRequestPem: `-----BEGIN CERTIFICATE REQUEST-----\n${name}\n-----END CERTIFICATE REQUEST-----\n`,
      };
    default:
      return {};
  }
}

/** Shared invoke mock: Azure credentials listing returns a fake kubeconfig; everything else echoes inputs. */
export function mockCall(args: {
  token: string;
  inputs: Record<string, unknown>;
}): Record<string, unknown> {
  if (args.token === "azure-native:containerservice:listManagedClusterUserCredentials") {
    return { kubeconfigs: [{ name: "clusterUser", value: FAKE_AKS_KUBECONFIG_B64 }] };
  }
  if (args.token === "azure-native:storage:listStorageAccountKeys") {
    return { keys: [{ keyName: "key1", value: "mock-account-key", permissions: "FULL" }] };
  }
  return args.inputs;
}
