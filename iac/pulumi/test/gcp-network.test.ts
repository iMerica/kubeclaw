import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";
import {
  DEFAULT_MAX_PODS_PER_NODE,
  DEFAULT_NODE_CIDR,
  DEFAULT_POD_CIDR,
  DEFAULT_SERVICE_CIDR,
  REQUIRED_APIS,
  cidrSize,
  maxNodesForPodRange,
  podIpsPerNode,
  resolveControlPlane,
  usableNodeIps,
} from "../src/providers/gcp/network.js";
import { poolsForSize } from "../src/sizes.js";

const resources: RecordedResource[] = [];
let net: import("../src/providers/gcp/network.js").GcpNetwork;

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
  const { GcpNetwork } = await import("../src/providers/gcp/network.js");
  net = new GcpNetwork("gke", {
    region: "us-central1",
    controlPlane: { authorizedNetworks: [{ name: "ops", cidr: "203.0.113.0/24" }] },
  });
  // Resources depending on API enablement register asynchronously; wait for them.
  await Promise.all(
    [net.network.id, net.subnetwork.id, net.router.id, net.nat.id].map(
      (o) => new Promise((resolve) => o.apply(resolve)),
    ),
  );
  await new Promise((r) => setTimeout(r, 50));
});

describe("GCP network CIDR math", () => {
  const largeMax = poolsForSize("large", { workerSpot: true }).reduce((n, p) => n + p.maxNodes, 0);

  it("large max nodes (incl. spot) fit the default pod range with headroom", () => {
    expect(largeMax).toBe(43);
    const capacity = maxNodesForPodRange(DEFAULT_POD_CIDR, DEFAULT_MAX_PODS_PER_NODE);
    expect(capacity).toBe(256);
    expect(capacity / largeMax).toBeGreaterThanOrEqual(2);
  });
  it("node subnet and service range have headroom", () => {
    expect(usableNodeIps(DEFAULT_NODE_CIDR)).toBeGreaterThanOrEqual(largeMax * 2);
    expect(cidrSize(DEFAULT_SERVICE_CIDR)).toBeGreaterThanOrEqual(4096);
  });
  it("podIpsPerNode follows GKE rule", () => {
    expect(podIpsPerNode(110)).toBe(256);
    expect(podIpsPerNode(32)).toBe(64);
    expect(() => podIpsPerNode(4)).toThrow();
  });
  it("rejects invalid CIDRs", () => {
    expect(() => cidrSize("10.0.0.0/33")).toThrow(/invalid CIDR/);
    expect(() => cidrSize("nope")).toThrow(/invalid CIDR/);
  });
});

describe("GCP network resources", () => {
  it("enables all required APIs without disabling on destroy", () => {
    const svcs = findResources(resources, "gcp:projects/service:Service");
    expect(svcs.map((s) => s.inputs.service).sort()).toEqual([...REQUIRED_APIS].sort());
    expect(svcs.every((s) => s.inputs.disableOnDestroy === false)).toBe(true);
  });
  it("creates a custom-mode VPC", () => {
    const [vpc] = findResources(resources, "gcp:compute/network:Network");
    expect(vpc?.inputs.autoCreateSubnetworks).toBe(false);
  });
  it("subnet has pods and services secondary ranges", () => {
    const subnets = findResources(resources, "gcp:compute/subnetwork:Subnetwork");
    expect(subnets).toHaveLength(1);
    const ranges = subnets[0]!.inputs.secondaryIpRanges as {
      rangeName: string;
      ipCidrRange: string;
    }[];
    expect(ranges.map((r) => r.rangeName).sort()).toEqual(["gke-pods", "gke-services"]);
    expect(ranges.find((r) => r.rangeName === "gke-pods")?.ipCidrRange).toBe(DEFAULT_POD_CIDR);
    expect(ranges.find((r) => r.rangeName === "gke-services")?.ipCidrRange).toBe(
      DEFAULT_SERVICE_CIDR,
    );
    expect(subnets[0]!.inputs.privateIpGoogleAccess).toBe(true);
  });
  it("creates a router and Cloud NAT covering all subnet ranges", () => {
    expect(findResources(resources, "gcp:compute/router:Router")).toHaveLength(1);
    const [nat] = findResources(resources, "gcp:compute/routerNat:RouterNat");
    expect(nat).toBeDefined();
    expect(nat!.inputs.sourceSubnetworkIpRangesToNat).toBe("ALL_SUBNETWORKS_ALL_IP_RANGES");
  });
  it("only one ingress firewall rule, scoped to the control plane range", () => {
    const fws = findResources(resources, "gcp:compute/firewall:Firewall");
    expect(fws).toHaveLength(1);
    expect(fws[0]!.inputs.sourceRanges).toEqual(["172.16.0.0/28"]);
  });
  it("exposes range names and private nodes", () => {
    expect(net.podRangeName).toBe("gke-pods");
    expect(net.serviceRangeName).toBe("gke-services");
    expect(net.privateNodes).toBe(true);
  });
});

describe("control-plane access", () => {
  it("private mode needs no authorized networks", () => {
    expect(resolveControlPlane({ mode: "private" }).mode).toBe("private");
  });
  it("public-authorized requires explicit CIDRs and rejects 0.0.0.0/0", () => {
    expect(() => resolveControlPlane({})).toThrow(/authorizedNetworks/);
    expect(() =>
      resolveControlPlane({ authorizedNetworks: [{ name: "all", cidr: "0.0.0.0/0" }] }),
    ).toThrow(/0\.0\.0\.0\/0/);
  });
  it("master CIDR must be /28", () => {
    expect(() => resolveControlPlane({ mode: "private", masterCidr: "172.16.0.0/24" })).toThrow(
      /\/28/,
    );
  });
});
