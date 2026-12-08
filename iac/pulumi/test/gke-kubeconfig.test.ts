import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { buildClusterSpec } from "../src/spec.js";
import type { StackConfig } from "../src/config.js";
import { buildGkeKubeconfig, gkeContextName } from "../src/providers/gcp/kubeconfig.js";

const resources: RecordedResource[] = [];
let createGcpProvider: typeof import("../src/providers/gcp/index.js").createGcpProvider;

beforeAll(async () => {
  await pulumi.runtime.setMocks(
    {
      newResource(args) {
        resources.push({ type: args.type, name: args.name, inputs: args.inputs });
        const state: Record<string, unknown> = { ...args.inputs };
        if (args.type === "gcp:container/cluster:Cluster") {
          state.endpoint = "203.0.113.10";
          state.masterAuth = { clusterCaCertificate: "Q0FEQVRB" };
        }
        return { id: `${args.name}-id`, state };
      },
      call: (args) => args.inputs,
    },
    "kubeclaw-cluster",
    "test",
    false,
  );
  ({ createGcpProvider } = await import("../src/providers/gcp/index.js"));
});

describe("buildGkeKubeconfig", () => {
  const raw = buildGkeKubeconfig({
    context: gkeContextName("p", "us-central1-a", "gcp-small"),
    endpoint: "203.0.113.10",
    caCertificate: "Q0FEQVRB",
  });
  const doc = JSON.parse(raw);
  it("uses gke-gcloud-auth-plugin exec auth", () => {
    expect(doc.users[0].user.exec.command).toBe("gke-gcloud-auth-plugin");
    expect(doc["current-context"]).toBe("gke_p_us-central1-a_gcp-small");
    expect(doc.clusters[0].cluster.server).toBe("https://203.0.113.10");
  });
  it("contains no static credentials", () => {
    for (const k of [
      "token",
      "client-key",
      "client-certificate",
      "password",
      "username",
      "auth-provider",
    ]) {
      expect(raw).not.toContain(`"${k}`);
    }
    expect(Object.keys(doc.users[0].user)).toEqual(["exec"]);
  });
});

describe("gcp provider provision()", () => {
  const cfg = {
    cloud: "gcp",
    size: "small",
    region: "us-central1",
    k8sVersion: "1.37",
    workerSpot: false,
    tags: {},
    gcp: { project: "proj" },
  } as StackConfig;

  it("returns a full ClusterResult with a kubeconfig free of static credentials", async () => {
    const spec = buildClusterSpec("gcp-small", cfg);
    const r = createGcpProvider({
      project: "proj",
      network: {
        controlPlane: { authorizedNetworks: [{ name: "office", cidr: "198.51.100.0/24" }] },
      },
    }).provision(spec);
    expect(r.cni).toBe("dataplane-v2");
    expect(r.defaultStorageClass).toBe("standard-rwo");
    const kc = await new Promise<string>((res) => r.kubeconfig.apply(res));
    const doc = JSON.parse(kc);
    expect(doc.users[0].user.exec.command).toBe("gke-gcloud-auth-plugin");
    expect(doc.clusters[0].cluster.server).toBe("https://203.0.113.10");
    expect(doc.clusters[0].cluster["certificate-authority-data"]).toBe("Q0FEQVRB");
    expect(kc).not.toMatch(/"(token|client-key-data|password)"/);
    expect(await new Promise((res) => r.clusterName.apply(res))).toBeTruthy();
    expect(await new Promise((res) => r.objectStore.endpoint.apply(res))).toBe(
      "https://storage.googleapis.com",
    );
    expect(r.k8sProvider).toBeDefined();
  });
});
