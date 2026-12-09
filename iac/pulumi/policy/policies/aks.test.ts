import { describe, expect, it } from "vitest";
import { aksApiAccess, aksPlatform } from "./aks-platform.js";
import { k8sVersionFloor } from "./k8s-version-floor.js";
import { workerPoolTaints } from "./worker-pool-taints.js";
import { runResourcePolicy, runStackPolicy } from "../testing.js";

const AKS = "azure-native:containerservice:ManagedCluster";
const POOL = "azure-native:containerservice:AgentPool";

const good = (over: Record<string, unknown> = {}) => ({
  sku: { name: "Base", tier: "Standard" },
  kubernetesVersion: "1.37",
  networkProfile: {
    networkPlugin: "azure",
    networkPluginMode: "overlay",
    networkDataplane: "cilium",
    networkPolicy: "cilium",
  },
  oidcIssuerProfile: { enabled: true },
  securityProfile: { workloadIdentity: { enabled: true } },
  addonProfiles: {},
  apiServerAccessProfile: { enablePrivateCluster: false, authorizedIPRanges: ["203.0.113.7/32"] },
  agentPoolProfiles: [{ name: "system", nodeLabels: { "kubeclaw.ai/pool": "system" } }],
  ...over,
});
const run = (props: Record<string, unknown>) =>
  runResourcePolicy(aksPlatform, [{ type: AKS, name: "c", props }]);

describe("aks-platform", () => {
  it("passes a compliant cluster", () => {
    expect(run(good())).toEqual([]);
  });
  it("passes a private cluster and an authorized list unknown at preview", () => {
    expect(run(good({ apiServerAccessProfile: { enablePrivateCluster: true } }))).toEqual([]);
    expect(
      run(
        good({ apiServerAccessProfile: { enablePrivateCluster: false, authorizedIPRanges: {} } }),
      ),
    ).toEqual([]);
  });
  it("rejects Automatic", () => {
    expect(run(good({ sku: { name: "Automatic" } }))).toHaveLength(1);
  });
  it("rejects a non-enforcing or non-Cilium network profile", () => {
    expect(run(good({ networkProfile: { networkPlugin: "kubenet" } }))).toHaveLength(1);
    expect(
      run(good({ networkProfile: { networkPlugin: "azure", networkPolicy: "azure" } })),
    ).toHaveLength(1);
  });
  it("rejects missing OIDC or workload identity", () => {
    expect(run(good({ oidcIssuerProfile: { enabled: false } }))).toHaveLength(1);
    expect(run(good({ securityProfile: {} }))).toHaveLength(1);
  });
  it("rejects the Azure Policy add-on", () => {
    expect(run(good({ addonProfiles: { azurepolicy: { enabled: true } } }))).toHaveLength(1);
    expect(run(good({ addonProfiles: { azurepolicy: { enabled: false } } }))).toEqual([]);
  });
});

const runApi = (props: Record<string, unknown>) =>
  runResourcePolicy(aksApiAccess, [{ type: AKS, name: "c", props }]);

describe("aks-api-access", () => {
  it("passes private, listed and preview-unknown ranges", () => {
    expect(runApi(good())).toEqual([]);
    expect(runApi(good({ apiServerAccessProfile: { enablePrivateCluster: true } }))).toEqual([]);
    expect(
      runApi(
        good({ apiServerAccessProfile: { enablePrivateCluster: false, authorizedIPRanges: {} } }),
      ),
    ).toEqual([]);
  });
  it("rejects a public API server with no or open authorized ranges", () => {
    expect(runApi(good({ apiServerAccessProfile: { enablePrivateCluster: false } }))).toHaveLength(
      1,
    );
    expect(
      runApi(
        good({ apiServerAccessProfile: { enablePrivateCluster: false, authorizedIPRanges: [] } }),
      ),
    ).toHaveLength(1);
    expect(
      runApi(
        good({
          apiServerAccessProfile: {
            enablePrivateCluster: false,
            authorizedIPRanges: ["0.0.0.0/0"],
          },
        }),
      ),
    ).toHaveLength(1);
  });
});

describe("k8s-version-floor on AKS", () => {
  const floor = (rs: Parameters<typeof runStackPolicy>[1]) => runStackPolicy(k8sVersionFloor, rs);
  it("passes 1.37 and rejects 1.36", () => {
    expect(floor([{ type: AKS, name: "c", props: { kubernetesVersion: "1.37" } }])).toEqual([]);
    expect(floor([{ type: AKS, name: "c", props: { kubernetesVersion: "1.36" } }])).toHaveLength(1);
    expect(floor([{ type: POOL, name: "p", props: { orchestratorVersion: "1.35" } }])).toHaveLength(
      1,
    );
  });
});

describe("worker-pool-taints on AKS", () => {
  const taints = (rs: Parameters<typeof runResourcePolicy>[1]) =>
    runResourcePolicy(workerPoolTaints, rs);
  it("passes pools with a label and no taints", () => {
    expect(
      taints([
        { type: POOL, name: "w", props: { nodeLabels: { "kubeclaw.ai/pool": "workers" } } },
        { type: AKS, name: "c", props: good() },
      ]),
    ).toEqual([]);
  });
  it("rejects permanent nodeTaints and a missing label", () => {
    const out = taints([
      {
        type: POOL,
        name: "w",
        props: { nodeLabels: {}, nodeTaints: ["a=b:NoSchedule"] },
      },
    ]);
    expect(out).toHaveLength(2);
  });
  it("checks the inline system pool", () => {
    expect(
      taints([{ type: AKS, name: "c", props: good({ agentPoolProfiles: [{ name: "system" }] }) }]),
    ).toHaveLength(1);
  });
});
