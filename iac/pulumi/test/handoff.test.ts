import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { stubProvider } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";
import type { ClusterHandoff, ClusterSpec } from "../src/types.js";

const resources: RecordedResource[] = [];
let handoff: ClusterHandoff;

/** Fixture mirrors the GKE small YAML example in HANDOFF-CONTRACT.md section 2. */
const spec: ClusterSpec = {
  stack: "gcp-small",
  cloud: "gcp",
  region: "us-central1",
  zones: ["us-central1-a"],
  k8sVersion: "1.37",
  size: "small",
  tags: {},
  pools: [
    {
      role: "system",
      vcpu: 4,
      memoryGiB: 16,
      minNodes: 1,
      maxNodes: 1,
      bootDiskGiB: 100,
      spot: false,
      labels: { "kubeclaw.ai/pool": "system" },
      taints: [],
    },
    {
      role: "workers",
      vcpu: 4,
      memoryGiB: 16,
      minNodes: 1,
      maxNodes: 2,
      bootDiskGiB: 100,
      spot: false,
      labels: { "kubeclaw.ai/pool": "workers" },
      taints: [],
    },
  ],
};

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
  const { Handoff } = await import("../src/baseline/handoff.js");
  const stub = stubProvider("gcp");
  const base = stub.provision(spec);
  const cluster = {
    ...base,
    clusterName: pulumi.output("kubeclaw-small"),
    cni: "dataplane-v2" as const,
    defaultStorageClass: "standard-rwo",
    objectStore: {
      endpoint: pulumi.output("https://storage.googleapis.com"),
      bucket: pulumi.output("kubeclaw-gcp-small-snapshots"),
      region: pulumi.output("us-central1"),
      pathStyle: true,
      credentials: pulumi.secret<Record<string, string>>({ accessKey: "AK", secretKey: "SK" }),
    },
  };
  const h = new Handoff("gcp-small", {
    spec,
    cluster,
    provider: { ...stub, machineType: () => "c3-standard-4" },
    k8sVersion: "1.37.0-gke.1",
    kubeContext: "gke_PROJECT_us-central1-a_kubeclaw-small",
    authPlugin: "gke-gcloud-auth-plugin",
    storageProvisioner: "pd.csi.storage.gke.io",
    caBundlePem: "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n",
    now: () => new Date("2026-12-07T00:00:00Z"),
  });
  handoff = await new Promise<ClusterHandoff>((r) => h.handoff.apply(r));
  await new Promise((r) => setTimeout(r, 100));
});

describe("Handoff", () => {
  it("matches the contract YAML example field for field", () => {
    expect(handoff).toEqual({
      apiVersion: "kubeclaw.ai/iac/v1alpha1",
      kind: "ClusterHandoff",
      cloud: "gcp",
      region: "us-central1",
      zones: ["us-central1-a"],
      clusterName: "kubeclaw-small",
      stack: "gcp-small",
      k8sVersion: "1.37.0-gke.1",
      cni: "dataplane-v2",
      sizeProfile: "small",
      kubeconfig: {
        path: "~/.kubeclaw/clusters/gcp-small.kubeconfig",
        context: "gke_PROJECT_us-central1-a_kubeclaw-small",
        authPlugin: "gke-gcloud-auth-plugin",
      },
      defaultStorageClass: { name: "standard-rwo", provisioner: "pd.csi.storage.gke.io" },
      objectStore: {
        endpoint: "https://storage.googleapis.com",
        bucket: "kubeclaw-gcp-small-snapshots",
        region: "us-central1",
        prefix: "kubeclaw/snapshots/",
        pathStyle: true,
        encryption: { mode: "SSE-S3" },
        credentialsSecretRef: {
          namespace: "kubeclaw-iac-system",
          name: "kubeclaw-objectstore-credentials",
          accessKeyKey: "accessKey",
          secretKeyKey: "secretKey",
        },
        caBundleRef: {
          namespace: "kubeclaw-iac-system",
          name: "kubeclaw-objectstore-ca",
          key: "ca.crt",
          kind: "ConfigMap",
        },
        retentionDays: 7,
      },
      nodePools: [
        {
          name: "system",
          role: "system",
          machineType: "c3-standard-4",
          min: 1,
          max: 1,
          labels: { "kubeclaw.ai/pool": "system" },
          taints: [],
        },
        {
          name: "workers",
          role: "workers",
          machineType: "c3-standard-4",
          min: 1,
          max: 2,
          labels: { "kubeclaw.ai/pool": "workers" },
          taints: [],
        },
      ],
      namespaces: { iac: "kubeclaw-iac-system" },
      generatedAt: "2026-12-07T00:00:00.000Z",
    });
  });

  it("creates the credentials Secret with contract name, namespace and keys", () => {
    const [s] = findResources(resources, "kubernetes:core/v1:Secret");
    expect(s).toBeDefined();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const i = s!.inputs as any;
    expect(i.metadata.name).toBe("kubeclaw-objectstore-credentials");
    expect(i.metadata.namespace).toBe("kubeclaw-iac-system");
    // Secret-marked values arrive wrapped as { signature, value } in the mock.
    const data = i.stringData.value ?? i.stringData;
    expect(Object.keys(data).sort()).toEqual(["accessKey", "secretKey"]);
    expect(data.accessKey.value ?? data.accessKey).toBe("AK");
    expect(data.secretKey.value ?? data.secretKey).toBe("SK");
  });

  it("creates the CA ConfigMap with key ca.crt", () => {
    const [c] = findResources(resources, "kubernetes:core/v1:ConfigMap");
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const i = c!.inputs as any;
    expect(i.metadata.name).toBe("kubeclaw-objectstore-ca");
    expect(i.metadata.namespace).toBe("kubeclaw-iac-system");
    expect(Object.keys(i.data)).toEqual(["ca.crt"]);
  });

  it("holds no secret values", () => {
    const text = JSON.stringify(handoff);
    expect(text).not.toContain("AK");
    expect(text).not.toContain("SK");
  });
});
