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
  const { NodePrep } = await import("../src/baseline/nodeprep.js");
  new NodePrep("node-prep");
  await new Promise((r) => setTimeout(r, 50));
});

function podSpec() {
  const [ds] = findResources(resources, "kubernetes:apps/v1:DaemonSet");
  expect(ds).toBeDefined();
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return (ds!.inputs as any).spec.template.spec;
}

describe("NodePrep", () => {
  it("creates a privileged hostNetwork DaemonSet with critical priority", () => {
    const spec = podSpec();
    expect(spec.hostNetwork).toBe(true);
    expect(spec.priorityClassName).toBe("system-node-critical");
    for (const c of [...spec.initContainers, ...spec.containers]) {
      expect(c.securityContext.privileged).toBe(true);
    }
  });

  it("pins every image by sha256 digest", () => {
    const spec = podSpec();
    for (const c of [...spec.initContainers, ...spec.containers]) {
      expect(c.image).toMatch(/@sha256:[0-9a-f]{64}$/);
    }
  });

  it("tolerates all taints, including the startup and any worker taint", () => {
    expect(podSpec().tolerations).toEqual([{ operator: "Exists" }]);
  });

  it("has liveness and readiness probes that check proxy_arp", () => {
    const [c] = podSpec().containers;
    for (const p of [c.livenessProbe, c.readinessProbe]) {
      expect(p.exec.command.join(" ")).toContain("/proc/sys/net/ipv4/conf/all/proxy_arp");
    }
  });

  it("grants only get/patch on nodes", () => {
    const [role] = findResources(resources, "kubernetes:rbac.authorization.k8s.io/v1:ClusterRole");
    expect(role!.inputs.rules).toEqual([
      { apiGroups: [""], resources: ["nodes"], verbs: ["get", "patch"] },
    ]);
  });
});

describe("node-prep scripts", () => {
  it("removes the startup taint only after a verified read-back", async () => {
    const m = await import("../src/baseline/nodeprep.js");
    const script = m.mainScript();
    expect(m.STARTUP_TAINT).toBe(
      "startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep=pending:NoSchedule",
    );
    expect(m.REMOVE_TAINT_CMD).toContain("kubectl taint nodes");
    expect(m.REMOVE_TAINT_CMD).toContain(
      "startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep:NoSchedule-",
    );
    const set = script.indexOf(m.SET_PROXY_ARP_CMD);
    const taint = script.indexOf(m.REMOVE_TAINT_CMD);
    expect(set).toBeGreaterThanOrEqual(0);
    expect(taint).toBeGreaterThan(set);
    // taint removal lives inside the success branch of the sysctl check
    expect(script.slice(set, taint)).not.toContain("else");
  });

  it("init script fails closed on unverified sysctl", async () => {
    const m = await import("../src/baseline/nodeprep.js");
    expect(m.initScript()).toContain("set -eu");
    expect(m.SET_PROXY_ARP_CMD).toContain('= "1" ]');
  });
});
