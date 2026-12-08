import { describe, expect, it } from "vitest";
import { noKubeclawComponents, noKubeclawComponentsUnknown } from "./no-kubeclaw-components.js";
import { workerPoolTaints } from "./worker-pool-taints.js";
import { runResourcePolicy } from "../testing.js";

const GKE_POOL = "gcp:container/nodePool:NodePool";
const NG = "aws:eks/nodeGroup:NodeGroup";
const labels = { "kubeclaw.ai/pool": "workers" };

describe("worker-pool-taints", () => {
  const run = (type: string, props: Record<string, unknown>) =>
    runResourcePolicy(workerPoolTaints, [{ type, props }]);
  it("passes GKE and EKS pools with the startup taint", () => {
    expect(
      run(GKE_POOL, {
        nodeConfig: {
          labels,
          taints: [
            {
              key: "startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep",
              value: "pending",
              effect: "NO_SCHEDULE",
            },
          ],
        },
      }),
    ).toEqual([]);
    expect(
      run(NG, {
        labels,
        taints: [
          {
            key: "startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep",
            value: "pending",
            effect: "NO_SCHEDULE",
          },
        ],
      }),
    ).toEqual([]);
  });
  it("rejects a missing startup taint", () => {
    expect(run(GKE_POOL, { nodeConfig: { labels } })).toHaveLength(1);
    expect(run(NG, { labels, taints: [] })).toHaveLength(1);
  });
  it("rejects a persistent worker taint and a missing pool label", () => {
    const startup = {
      key: "startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep",
      value: "pending",
      effect: "NO_SCHEDULE",
    };
    expect(
      run(NG, {
        labels,
        taints: [startup, { key: "kubeclaw.ai/workers", value: "true", effect: "NO_SCHEDULE" }],
      }),
    ).toHaveLength(1);
    expect(run(NG, { labels: {}, taints: [startup] })).toHaveLength(1);
  });
});

describe("no-kubeclaw-components", () => {
  const run = (type: string, props: Record<string, unknown>) =>
    runResourcePolicy(noKubeclawComponents, [{ type, props }]);
  it("passes a baseline DaemonSet and an unrelated chart", () => {
    expect(
      run("kubernetes:apps/v1:DaemonSet", {
        metadata: { name: "node-prep", namespace: "kube-system" },
      }),
    ).toEqual([]);
    expect(
      run("kubernetes:helm.sh/v3:Release", { chart: "cilium", namespace: "kube-system" }),
    ).toEqual([]);
  });
  it("passes the IaC-owned baseline names", () => {
    for (const name of [
      "kubeclaw-iac-system",
      "kubeclaw-node-prep",
      "kubeclaw-objectstore-credentials",
      "kubeclaw-objectstore-ca",
    ]) {
      expect(
        run("kubernetes:core/v1:ConfigMap", {
          metadata: { name, namespace: "kubeclaw-iac-system" },
        }),
      ).toEqual([]);
    }
    expect(
      run("kubernetes:core/v1:Namespace", { metadata: { name: "kubeclaw-workers" } }),
    ).toHaveLength(1);
  });
  it("rejects KubeClaw-owned namespaces", () => {
    for (const ns of [
      "oce-system",
      "ate-system",
      "kubeclaw-workers",
      "kubeclaw-model-gateway",
      "otel-system",
    ]) {
      expect(run("kubernetes:core/v1:Namespace", { metadata: { name: ns } })).toHaveLength(1);
    }
  });
  it("rejects helm releases of owned components", () => {
    expect(
      run("kubernetes:helm.sh/v3:Release", { chart: "agentgateway", namespace: "x" }),
    ).toHaveLength(1);
    expect(run("kubernetes:helm.sh/v3:Release", { chart: "opentelemetry-collector" })).toHaveLength(
      1,
    );
    expect(run("kubernetes:helm.sh/v3:Release", { chart: "kubeclaw" })).toHaveLength(1);
    expect(
      run("kubernetes:helm.sh/v3:Release", { chart: "x", namespace: "ate-system" }),
    ).toHaveLength(1);
  });
  it("applies the owned-name allowlist to names and namespaces only, not chart or releaseName", () => {
    expect(
      run("kubernetes:helm.sh/v3:Release", { chart: "kubeclaw-node-prep", namespace: "x" }),
    ).toHaveLength(1);
    expect(
      run("kubernetes:helm.sh/v3:Release", { chart: "x", releaseName: "kubeclaw-iac-system" }),
    ).toHaveLength(1);
    expect(
      run("kubernetes:helm.sh/v3:Release", {
        chart: "x",
        repositoryOpts: { repo: "https://charts.example.com/openclaw" },
      }),
    ).toHaveLength(1);
  });
  it("allows the Cluster Autoscaler release", () => {
    expect(
      run("kubernetes:helm.sh/v3:Release", {
        name: "cluster-autoscaler",
        chart: "cluster-autoscaler",
        namespace: "kube-system",
        repositoryOpts: { repo: "https://kubernetes.github.io/autoscaler" },
      }),
    ).toEqual([]);
  });
  it("does not throw on unknown fields and still checks the known ones", () => {
    const unknownProps = (known: Record<string, unknown>) =>
      new Proxy(known, {
        get(t, k) {
          if (typeof k === "string" && !(k in t)) {
            throw new Error(`value at .${k} can't be known during preview`);
          }
          return Reflect.get(t, k);
        },
      });
    expect(run("kubernetes:helm.sh/v3:Release", unknownProps({ chart: "cilium" }))).toEqual([]);
    expect(run("kubernetes:helm.sh/v3:Release", unknownProps({ chart: "kubeclaw" }))).toHaveLength(
      1,
    );
  });
  it("rejects GKE managed Agent Substrate / Agent Gateway fields", () => {
    expect(
      run("gcp:container/cluster:Cluster", {
        addonsConfig: { agentGatewayConfig: { enabled: true } },
      }),
    ).toHaveLength(1);
    expect(
      run("gcp:container/cluster:Cluster", {
        addonsConfig: { httpLoadBalancing: { disabled: false } },
      }),
    ).toEqual([]);
  });
});

describe("worker-pool-taints under the real analyzer", () => {
  it("does not flag the startup taint when each access yields a fresh object", () => {
    const taint = () => ({
      key: "startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep",
      value: "pending",
      effect: "NO_SCHEDULE",
    });
    const taints = new Proxy([taint()], {
      get: (t, k) => (k === "0" ? taint() : Reflect.get(t, k)),
    });
    const out = runResourcePolicy(workerPoolTaints, [
      {
        type: "gcp:container/nodePool:NodePool",
        props: { nodeConfig: { taints, labels: { "kubeclaw.ai/pool": "system" } } },
      },
    ]);
    expect(out).toEqual([]);
  });
});

describe("no-kubeclaw-components-unknown (advisory)", () => {
  const unknownProps = (known: Record<string, unknown>) =>
    new Proxy(known, {
      get(t, k) {
        if (typeof k === "string" && !(k in t)) {
          throw new Error(`value at .${k} can't be known during preview`);
        }
        return Reflect.get(t, k);
      },
    });
  const run = (type: string, props: Record<string, unknown>) =>
    runResourcePolicy(noKubeclawComponentsUnknown, [{ type, name: "r1", props }]);
  it("is advisory so it cannot fail a preview", () => {
    expect(noKubeclawComponentsUnknown.enforcementLevel).toBe("advisory");
  });
  it("notes unknown fields on Kubernetes resources", () => {
    const out = run("kubernetes:helm.sh/v3:Release", unknownProps({ chart: "cilium" }));
    expect(out).toHaveLength(1);
    expect(out[0]).toContain("unknown at preview");
    expect(out[0]).toContain("namespace");
  });
  it("is silent when everything is known, and for non-Kubernetes types", () => {
    expect(
      run("kubernetes:core/v1:Namespace", {
        chart: "a",
        releaseName: "a",
        file: "a",
        repositoryOpts: {},
        name: "a",
        namespace: "a",
        metadata: { name: "a", namespace: "a" },
      }),
    ).toEqual([]);
    expect(run("aws:iam/role:Role", unknownProps({}))).toEqual([]);
  });
});
