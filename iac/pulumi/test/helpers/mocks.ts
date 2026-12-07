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
        return { id: `${args.name}-id`, state: args.inputs };
      },
      call(args) {
        return args.inputs;
      },
    },
    "kubeclaw-cluster",
    stack,
    false,
  );
  pulumi.runtime.setAllConfig({ "kubeclaw:cluster": JSON.stringify(config) });

  vi.resetModules();
  vi.doMock("../../src/providers/registry.js", () => ({
    getProvider: (cloud: CloudId) => opts.providers?.[cloud] ?? stubProvider(cloud),
  }));
  const mod = (await import("../../src/index.js")) as Record<string, unknown>;
  vi.doUnmock("../../src/providers/registry.js");

  const outputs: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(mod)) {
    const o = pulumi.output(v as pulumi.Input<unknown>) as pulumi.Output<unknown>;
    outputs[k] = await new Promise<unknown>((resolve) => o.apply(resolve));
  }
  return { resources, outputs };
}
