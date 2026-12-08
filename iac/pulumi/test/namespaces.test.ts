import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";

const resources: RecordedResource[] = [];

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
  const { Namespaces } = await import("../src/baseline/namespaces.js");
  const { NodePrep } = await import("../src/baseline/nodeprep.js");
  const ns = new Namespaces("ns");
  new NodePrep("node-prep", { namespace: ns.iac });
  await new Promise((r) => setTimeout(r, 50));
});

describe("Namespaces", () => {
  it("creates only IaC-owned namespaces (and exactly one with node-prep sharing it)", async () => {
    const { IAC_OWNED_NAMESPACES } = await import("../src/baseline/namespaces.js");
    const names = findResources(resources, "kubernetes:core/v1:Namespace").map(
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      (r) => (r.inputs as any).metadata.name as string,
    );
    expect(names).toEqual(["kubeclaw-iac-system"]);
    for (const n of names) expect(IAC_OWNED_NAMESPACES).toContain(n);
  });

  it("never creates KubeClaw-owned namespaces", () => {
    const names = findResources(resources, "kubernetes:core/v1:Namespace").map(
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      (r) => (r.inputs as any).metadata.name as string,
    );
    for (const n of names) {
      expect(n).not.toMatch(/^(ate-system|oce-system|kubeclaw-workers|kubeclaw(-gw|-probe)?)$/);
    }
  });

  it("labels managed-by=kubeclaw-iac and sets no PodSecurity labels", () => {
    const [ns] = findResources(resources, "kubernetes:core/v1:Namespace");
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const labels = (ns!.inputs as any).metadata.labels as Record<string, string>;
    expect(labels["app.kubernetes.io/managed-by"]).toBe("kubeclaw-iac");
    expect(Object.keys(labels).filter((k) => k.startsWith("pod-security.kubernetes.io"))).toEqual(
      [],
    );
  });
});
