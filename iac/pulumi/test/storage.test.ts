import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";

const resources: RecordedResource[] = [];
const ANN = "storageclass.kubernetes.io/is-default-class";

/** Final default-state per class name, applying patches after creates. */
function defaults(rs: RecordedResource[]): string[] {
  const state = new Map<string, string>();
  for (const r of rs) {
    if (!r.type.startsWith("kubernetes:storage.k8s.io/v1:StorageClass")) continue;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const md = (r.inputs as any).metadata;
    state.set(md.name, md.annotations?.[ANN] ?? "false");
  }
  return [...state].filter(([, v]) => v === "true").map(([k]) => k);
}

beforeAll(async () => {
  await pulumi.runtime.setMocks(
    {
      newResource(args) {
        resources.push({ type: args.type, name: args.name, inputs: args.inputs });
        return { id: `${args.name}-id`, state: args.inputs };
      },
      call: (args) => args.inputs,
    },
    "kubeclaw-cluster",
    "test",
    false,
  );
  const { Storage } = await import("../src/baseline/storage.js");
  new Storage("gke", {
    name: "standard-rwo",
    provisioner: "pd.csi.storage.gke.io",
    parameters: { type: "pd-balanced" },
    makeDefault: true,
    demoteDefaults: ["standard", "standard-rwo"],
  });
  new Storage("eks", {
    name: "gp3",
    provisioner: "ebs.csi.aws.com",
    parameters: { type: "gp3" },
    makeDefault: true,
    demoteDefaults: ["gp2"],
  });
  await new Promise((r) => setTimeout(r, 50));
});

describe("Storage", () => {
  it("renders exactly one default per fixture", () => {
    const gke = resources.filter((r) => r.name.startsWith("gke-"));
    const eks = resources.filter((r) => r.name.startsWith("eks-"));
    expect(defaults(gke)).toEqual(["standard-rwo"]);
    expect(defaults(eks)).toEqual(["gp3"]);
  });

  it("demotes other defaults via patch and never itself", () => {
    const patches = findResources(resources, "kubernetes:storage.k8s.io/v1:StorageClassPatch");
    expect(patches.map((p) => p.name).sort()).toEqual(["eks-demote-gp2", "gke-demote-standard"]);
  });

  it("uses WaitForFirstConsumer, expansion and Delete reclaim", () => {
    for (const c of findResources(resources, "kubernetes:storage.k8s.io/v1:StorageClass")) {
      expect(c.inputs.volumeBindingMode).toBe("WaitForFirstConsumer");
      expect(c.inputs.allowVolumeExpansion).toBe(true);
      expect(c.inputs.reclaimPolicy).toBe("Delete");
    }
  });
});
