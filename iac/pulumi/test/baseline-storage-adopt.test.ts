import { beforeAll, describe, expect, it, vi } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import type { ClusterHandoff, ClusterSpec } from "../src/types.js";

const SC = "kubernetes:storage.k8s.io/v1:StorageClass";
const all: RecordedResource[] = [];
const byCloud: Record<string, RecordedResource[]> = {};
const handoffs: Record<string, ClusterHandoff> = {};

function specFor(cloud: "gcp" | "aws" | "azure"): ClusterSpec {
  return {
    stack: `${cloud}-small`,
    cloud,
    region: "eastus2",
    zones: ["1"],
    k8sVersion: "1.37",
    size: "small",
    tags: {},
    pools: [],
  };
}

beforeAll(async () => {
  const cases = [
    { cloud: "gcp", sc: "standard-rwo", prov: "pd.csi.storage.gke.io", adopt: undefined },
    { cloud: "aws", sc: "gp3", prov: "ebs.csi.aws.com", adopt: undefined },
    { cloud: "azure", sc: "managed-csi", prov: "disk.csi.azure.com", adopt: "existing" as const },
  ] as const;
  for (const c of cases) {
    vi.resetModules();
    const pulumi = await import("@pulumi/pulumi");
    const k8s = await import("@pulumi/kubernetes");
    const { stubProvider } = await import("./helpers/mocks.js");
    await pulumi.runtime.setMocks(
      {
        newResource(args) {
          all.push({ type: args.type, name: args.name, inputs: args.inputs });
          return { id: `${args.name}-id`, state: args.inputs };
        },
        call: (args) => args.inputs,
      },
      "kubeclaw-cluster",
      "test",
      false,
    );
    const { applyBaseline } = await import("../src/baseline/index.js");
    const before = all.length;
    const spec = specFor(c.cloud);
    const provider = stubProvider(c.cloud);
    const k8sProvider = new k8s.Provider(`k8s-${c.cloud}`, {});
    const cluster = { ...provider.provision(spec), k8sProvider, defaultStorageClass: c.sc };
    const h = applyBaseline({
      spec,
      cluster,
      provider,
      kubeContext: "ctx",
      authPlugin: "none",
      storage: { provisioner: c.prov, adopt: c.adopt },
      caBundlePem: "PEM",
    });
    handoffs[c.cloud] = await new Promise<ClusterHandoff>((r) => h.handoff.apply(r));
    await new Promise((r) => setTimeout(r, 100));
    byCloud[c.cloud] = all.slice(before);
  }
});

describe("baseline storage adopt", () => {
  it("creates no StorageClass for azure but still reports managed-csi", () => {
    expect(byCloud.azure!.filter((r) => r.type.startsWith(SC))).toHaveLength(0);
    expect(handoffs.azure!.defaultStorageClass).toEqual({
      name: "managed-csi",
      provisioner: "disk.csi.azure.com",
    });
  });

  it("still creates the StorageClass for gcp and aws", () => {
    for (const cloud of ["gcp", "aws"]) {
      const scs = byCloud[cloud]!.filter((r) => r.type === SC);
      expect(scs.length).toBeGreaterThanOrEqual(1);
    }
  });
});
