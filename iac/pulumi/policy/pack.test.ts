/** Pack-level fixtures: one compliant program per cloud, and one violating program per policy. */
import { describe, expect, it } from "vitest";
import type { ResourceValidationPolicy, StackValidationPolicy } from "@pulumi/policy";
import { policies } from "./policies/index.js";
import { runResourcePolicy, runStackPolicy, type FakeResource } from "./testing.js";

const startup = {
  key: "startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep",
  value: "pending",
  effect: "NO_SCHEDULE",
};
const labels = { "kubeclaw.ai/pool": "workers" };

const gkeCompliant: FakeResource[] = [
  {
    type: "gcp:container/cluster:Cluster",
    props: {
      enableAutopilot: false,
      minMasterVersion: "1.37.1-gke.100",
      releaseChannel: { channel: "RAPID" },
      datapathProvider: "ADVANCED_DATAPATH",
      workloadIdentityConfig: { workloadPool: "p.svc.id.goog" },
    },
  },
  {
    type: "gcp:container/nodePool:NodePool",
    props: { version: "1.37.1", nodeConfig: { labels, taints: [startup] } },
  },
  {
    type: "gcp:storage/bucket:Bucket",
    props: { uniformBucketLevelAccess: true, publicAccessPrevention: "enforced" },
  },
  {
    type: "kubernetes:apps/v1:DaemonSet",
    props: { metadata: { name: "node-prep", namespace: "kube-system" } },
  },
];

const awsCompliant: FakeResource[] = [
  { type: "aws:eks/cluster:Cluster", props: { version: "1.37" } },
  {
    type: "aws:eks/addon:Addon",
    props: {
      addonName: "vpc-cni",
      configurationValues: JSON.stringify({
        enableNetworkPolicy: "true",
        env: { NETWORK_POLICY_ENFORCING_MODE: "strict" },
      }),
    },
  },
  { type: "aws:eks/nodeGroup:NodeGroup", props: { labels, taints: [startup] } },
  { type: "aws:s3/bucketV2:BucketV2", props: {} },
  {
    type: "aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock",
    props: {
      blockPublicAcls: true,
      blockPublicPolicy: true,
      ignorePublicAcls: true,
      restrictPublicBuckets: true,
    },
  },
  {
    type: "aws:s3/bucketServerSideEncryptionConfigurationV2:BucketServerSideEncryptionConfigurationV2",
    props: {},
  },
  {
    type: "aws:s3/bucketPolicy:BucketPolicy",
    props: {
      policy: JSON.stringify({
        Statement: [{ Effect: "Deny", Condition: { Bool: { "aws:SecureTransport": "false" } } }],
      }),
    },
  },
];

const aksCompliant: FakeResource[] = [
  {
    type: "azure-native:containerservice:ManagedCluster",
    props: {
      sku: { name: "Base", tier: "Standard" },
      kubernetesVersion: "1.37",
      networkProfile: {
        networkPlugin: "azure",
        networkDataplane: "cilium",
        networkPolicy: "cilium",
      },
      oidcIssuerProfile: { enabled: true },
      securityProfile: { workloadIdentity: { enabled: true } },
      addonProfiles: {},
      apiServerAccessProfile: {
        enablePrivateCluster: false,
        authorizedIPRanges: ["203.0.113.7/32"],
      },
      agentPoolProfiles: [{ name: "system", nodeLabels: { "kubeclaw.ai/pool": "system" } }],
    },
  },
  {
    type: "azure-native:containerservice:AgentPool",
    props: { orchestratorVersion: "1.37", nodeLabels: labels },
  },
];

function evaluate(
  policy: ResourceValidationPolicy | StackValidationPolicy,
  rs: FakeResource[],
): string[] {
  return "validateStack" in policy ? runStackPolicy(policy, rs) : runResourcePolicy(policy, rs);
}

function violations(rs: FakeResource[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const p of policies) {
    const n = evaluate(p as ResourceValidationPolicy | StackValidationPolicy, rs).length;
    if (n > 0) out[p.name] = n;
  }
  return out;
}

/** Replace the first resource of a type with a mutated copy of its props. */
function mutate(
  base: FakeResource[],
  type: string,
  patch: Record<string, unknown>,
): FakeResource[] {
  return base.map((r) => (r.type === type ? { ...r, props: { ...r.props, ...patch } } : r));
}

describe("policy pack", () => {
  it("has mandatory policies plus the two advisory unknown-value notes, with unique names", () => {
    const advisory = policies.filter((p) => p.enforcementLevel !== "mandatory").map((p) => p.name);
    expect(advisory.sort()).toEqual(["bucket-acl-unknown", "no-kubeclaw-components-unknown"]);
    expect(new Set(policies.map((p) => p.name)).size).toBe(policies.length);
  });
  it("accepts the compliant GKE and EKS programs", () => {
    expect(violations(gkeCompliant)).toEqual({});
    expect(violations(awsCompliant)).toEqual({});
    expect(violations(aksCompliant)).toEqual({});
  });

  const bad: Array<[string, FakeResource[]]> = [
    [
      "gke-standard-only",
      mutate(gkeCompliant, "gcp:container/cluster:Cluster", { enableAutopilot: true }),
    ],
    [
      "eks-no-fargate",
      [...awsCompliant, { type: "aws:eks/fargateProfile:FargateProfile", props: {} }],
    ],
    ["k8s-version-floor", mutate(awsCompliant, "aws:eks/cluster:Cluster", { version: "1.35" })],
    [
      "enforcing-cni-gke",
      mutate(gkeCompliant, "gcp:container/cluster:Cluster", {
        datapathProvider: "LEGACY_DATAPATH",
      }),
    ],
    [
      "aks-platform",
      mutate(aksCompliant, "azure-native:containerservice:ManagedCluster", {
        sku: { name: "Automatic" },
      }),
    ],
    [
      "aks-api-access",
      mutate(aksCompliant, "azure-native:containerservice:ManagedCluster", {
        apiServerAccessProfile: { enablePrivateCluster: false, authorizedIPRanges: ["0.0.0.0/0"] },
      }),
    ],
    [
      "k8s-version-floor",
      mutate(aksCompliant, "azure-native:containerservice:ManagedCluster", {
        kubernetesVersion: "1.36",
      }),
    ],
    [
      "worker-pool-taints",
      mutate(aksCompliant, "azure-native:containerservice:AgentPool", {
        nodeTaints: ["a=b:NoSchedule"],
      }),
    ],
    ["enforcing-cni-eks", awsCompliant.filter((r) => r.type !== "aws:eks/addon:Addon")],
    [
      "workload-identity",
      mutate(gkeCompliant, "gcp:container/cluster:Cluster", { workloadIdentityConfig: undefined }),
    ],
    ["worker-pool-taints", mutate(awsCompliant, "aws:eks/nodeGroup:NodeGroup", { taints: [] })],
    [
      "no-kubeclaw-components",
      [
        ...gkeCompliant,
        { type: "kubernetes:core/v1:Namespace", props: { metadata: { name: "ate-system" } } },
      ],
    ],
    [
      "bucket-private-gcs",
      mutate(gkeCompliant, "gcp:storage/bucket:Bucket", { publicAccessPrevention: "inherited" }),
    ],
    [
      "bucket-private-azure",
      [
        ...aksCompliant,
        {
          type: "azure-native:storage:StorageAccount",
          props: {
            enableHttpsTrafficOnly: true,
            minimumTlsVersion: "TLS1_0",
            allowBlobPublicAccess: false,
          },
        },
      ],
    ],
    [
      "bucket-private-s3",
      awsCompliant.filter(
        (r) => r.type !== "aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock",
      ),
    ],
  ];

  it.each(bad)("%s rejects its violating fixture", (name, fixture) => {
    expect(violations(fixture)[name]).toBeGreaterThan(0);
  });
  it("every mandatory policy has a violating fixture", () => {
    expect(new Set(bad.map(([n]) => n))).toEqual(
      new Set(policies.filter((p) => p.enforcementLevel === "mandatory").map((p) => p.name)),
    );
  });
});
