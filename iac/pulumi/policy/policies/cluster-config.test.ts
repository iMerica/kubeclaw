import { describe, expect, it } from "vitest";
import { eksEnforcingCni, gkeEnforcingCni } from "./enforcing-cni.js";
import { k8sVersionFloor } from "./k8s-version-floor.js";
import { workloadIdentity } from "./workload-identity.js";
import { runResourcePolicy, runStackPolicy } from "../testing.js";

const GKE = "gcp:container/cluster:Cluster";
const EKS = "aws:eks/cluster:Cluster";
const ADDON = "aws:eks/addon:Addon";
const cni = (extra = {}) => ({
  type: ADDON,
  props: {
    addonName: "vpc-cni",
    configurationValues: JSON.stringify({
      enableNetworkPolicy: "true",
      env: { NETWORK_POLICY_ENFORCING_MODE: "strict" },
      ...extra,
    }),
  },
});

describe("k8s-version-floor", () => {
  const run = (rs: Parameters<typeof runStackPolicy>[1]) => runStackPolicy(k8sVersionFloor, rs);
  it("passes GKE 1.37 on RAPID and EKS 1.37", () => {
    expect(
      run([
        {
          type: GKE,
          props: { minMasterVersion: "1.37.1-gke.100", releaseChannel: { channel: "RAPID" } },
        },
      ]),
    ).toEqual([]);
    expect(run([{ type: EKS, props: { version: "1.37" } }])).toEqual([]);
  });
  it("rejects GKE below 1.34", () => {
    expect(run([{ type: GKE, props: { minMasterVersion: "1.33.5" } }])).toHaveLength(1);
  });
  it("rejects GKE 1.36 without ack and accepts it with ack", () => {
    expect(run([{ type: GKE, props: { minMasterVersion: "1.36.2" } }])).toHaveLength(1);
    expect(
      run([
        {
          type: GKE,
          props: {
            minMasterVersion: "1.36.2",
            resourceLabels: { "kubeclaw-beta-cert-apis": "enabled" },
          },
        },
      ]),
    ).toEqual([]);
  });
  it("rejects the EXTENDED channel", () => {
    expect(run([{ type: GKE, props: { releaseChannel: { channel: "EXTENDED" } } }])).toHaveLength(
      1,
    );
  });
  it("rejects EKS below 1.37", () => {
    expect(run([{ type: EKS, props: { version: "1.36" } }])).toHaveLength(1);
  });
  it("rejects a GKE node pool below the floor", () => {
    expect(
      run([{ type: "gcp:container/nodePool:NodePool", props: { version: "1.32.1" } }]),
    ).toHaveLength(1);
  });
});

describe("enforcing-cni", () => {
  it("gke: passes Dataplane V2, rejects legacy", () => {
    expect(
      runResourcePolicy(gkeEnforcingCni, [
        { type: GKE, props: { datapathProvider: "ADVANCED_DATAPATH" } },
      ]),
    ).toEqual([]);
    expect(
      runResourcePolicy(gkeEnforcingCni, [
        { type: GKE, props: { datapathProvider: "LEGACY_DATAPATH" } },
      ]),
    ).toHaveLength(1);
    expect(runResourcePolicy(gkeEnforcingCni, [{ type: GKE, props: {} }])).toHaveLength(1);
  });
  it("eks: passes strict vpc-cni and cilium", () => {
    expect(runStackPolicy(eksEnforcingCni, [{ type: EKS, props: {} }, cni()])).toEqual([]);
    expect(
      runStackPolicy(eksEnforcingCni, [
        { type: EKS, props: {} },
        { type: "kubernetes:helm.sh/v3:Release", props: { chart: "cilium" } },
      ]),
    ).toEqual([]);
  });
  it("eks: rejects missing, non-strict, or disabled network policy", () => {
    expect(runStackPolicy(eksEnforcingCni, [{ type: EKS, props: {} }])).toHaveLength(1);
    expect(
      runStackPolicy(eksEnforcingCni, [
        { type: EKS, props: {} },
        cni({ env: { NETWORK_POLICY_ENFORCING_MODE: "standard" } }),
      ]),
    ).toHaveLength(1);
    expect(
      runStackPolicy(eksEnforcingCni, [
        { type: EKS, props: {} },
        cni({ enableNetworkPolicy: "false" }),
      ]),
    ).toHaveLength(1);
  });
  it("eks: ignores stacks without EKS", () => {
    expect(runStackPolicy(eksEnforcingCni, [])).toEqual([]);
  });
});

describe("workload-identity", () => {
  it("passes with a workload pool, rejects without", () => {
    expect(
      runResourcePolicy(workloadIdentity, [
        { type: GKE, props: { workloadIdentityConfig: { workloadPool: "p.svc.id.goog" } } },
      ]),
    ).toEqual([]);
    expect(runResourcePolicy(workloadIdentity, [{ type: GKE, props: {} }])).toHaveLength(1);
  });
});
