/**
 * AKS Standard control plane (Phase 6.2). Node pools: nodepools.ts.
 *
 * Preflight facts satisfied here (OVERVIEW sections 3 and 4, MATRIX-0.3 section 6, 6.1 findings):
 *  - K8s 1.37 (GA on AKS since Oct 2026). Auto-upgrade channel `none` so the pin holds; node OS channel NodeImage.
 *  - Enforcing CNI: Azure CNI powered by Cilium in overlay mode (networkPlugin azure, mode overlay,
 *    networkDataplane cilium, networkPolicy cilium). Cilium enforces Kubernetes NetworkPolicy natively.
 *  - Workload Identity and the OIDC issuer are on.
 *  - AKS Standard (sku name Base), never Automatic: Automatic forbids privileged pods and custom node config.
 *    NOT enabled: Azure Policy add-on, Deployment Safeguards (either could deny the privileged atelet pods),
 *    any managed Agent Substrate / gateway offering, and no add-on profiles at all.
 *  - Default CSI StorageClass: AKS ships `managed-csi` as default and reconciles/overwrites its built-in
 *    classes, so the baseline must not patch them (see index.ts storage notes).
 *  - Private nodes (network.ts). The API server is public with an authorized IP list (same stance as gcp/aws:
 *    required, 0.0.0.0/0 rejected), or fully private with `privateCluster`. The NAT egress IP is appended to the
 *    list, otherwise the nodes themselves would be locked out of the public API endpoint.
 *  - Local accounts disabled by default: Entra ID auth with admin groups (aadProfile.managed). Configurable.
 *  - Identity: a user-assigned managed identity with Network Contributor on the VNet, created BEFORE the
 *    cluster (a system-assigned identity cannot be granted subnet rights before the cluster exists).
 */
import * as azure from "@pulumi/azure-native";
import * as pulumi from "@pulumi/pulumi";
import type { ClusterSpec } from "../../types.js";
import type { AzureNetwork } from "./network.js";
import { poolInputs, poolNames, systemPool } from "./nodepools.js";

/** Built-in role "Network Contributor". */
export const NETWORK_CONTRIBUTOR_ROLE_ID = "4d97b98b-1d4f-4787-a291-c67834d212e7";

export function dnsServiceIp(serviceCidr: string): string {
  const m = /^(\d+)\.(\d+)\.(\d+)\.\d+\/\d+$/.exec(serviceCidr);
  if (!m) throw new Error(`invalid service CIDR '${serviceCidr}'`);
  return `${m[1]}.${m[2]}.${m[3]}.10`;
}

/** Network profile: Azure CNI Overlay with the Cilium dataplane and Cilium network policy (preflight rule 2). */
export function networkProfile(net: { podCidr: string; serviceCidr: string }) {
  return {
    networkPlugin: "azure",
    networkPluginMode: "overlay",
    networkDataplane: "cilium",
    networkPolicy: "cilium",
    loadBalancerSku: "standard",
    outboundType: "userAssignedNATGateway",
    podCidr: net.podCidr,
    serviceCidr: net.serviceCidr,
    dnsServiceIP: dnsServiceIp(net.serviceCidr),
  };
}

export interface AksClusterArgs {
  spec: ClusterSpec;
  network: AzureNetwork;
  subscriptionId: string;
  /** Public API access list. Required unless privateCluster. No 0.0.0.0/0. The NAT IP is added. */
  authorizedIpRanges?: string[];
  privateCluster?: boolean;
  /** Entra group object IDs with cluster-admin. Required while local accounts are disabled. */
  adminGroupObjectIds?: string[];
  /** Default true. */
  disableLocalAccounts?: boolean;
  /** Default Free for small, Standard for medium and large. */
  skuTier?: "Free" | "Standard";
  /** Default on for medium and large: CanNotDelete lock on the resource group. */
  deletionProtection?: boolean;
}

export class AksCluster extends pulumi.ComponentResource {
  public readonly cluster: azure.containerservice.ManagedCluster;
  public readonly identity: azure.managedidentity.UserAssignedIdentity;
  public readonly privateCluster: boolean;

  constructor(name: string, args: AksClusterArgs, opts?: pulumi.ComponentResourceOptions) {
    super("kubeclaw:azure:AksCluster", name, {}, opts);
    const { spec, network } = args;
    const child = { parent: this };
    const tags = { ...spec.tags, "kubeclaw.ai/managed-by": "kubeclaw-iac" };
    const rg = network.resourceGroup.name;
    const location = network.resourceGroup.location;
    this.privateCluster = args.privateCluster ?? false;
    const disableLocal = args.disableLocalAccounts ?? true;
    const ranges = args.authorizedIpRanges ?? [];

    if (!this.privateCluster && ranges.length === 0) {
      throw new Error(
        "AKS public API server requires authorizedIpRanges (or set privateCluster=true)",
      );
    }
    if (ranges.includes("0.0.0.0/0"))
      throw new Error("authorizedIpRanges must not contain 0.0.0.0/0");
    const admins = args.adminGroupObjectIds ?? [];
    if (disableLocal && admins.length === 0) {
      throw new Error(
        "AKS with local accounts disabled requires adminGroupObjectIds (or set disableLocalAccounts=false)",
      );
    }

    this.identity = new azure.managedidentity.UserAssignedIdentity(
      `${name}-identity`,
      { resourceGroupName: rg, location, tags },
      child,
    );
    const netRole = new azure.authorization.RoleAssignment(
      `${name}-net-role`,
      {
        principalId: this.identity.principalId,
        principalType: "ServicePrincipal",
        roleDefinitionId: `/subscriptions/${args.subscriptionId}/providers/Microsoft.Authorization/roleDefinitions/${NETWORK_CONTRIBUTOR_ROLE_ID}`,
        scope: network.vnet.id,
      },
      { ...child, dependsOn: [network] },
    );

    const sys = systemPool(spec);
    const sysName = poolNames(spec.pools)[spec.pools.indexOf(sys)]!;
    const tier = args.skuTier ?? (spec.size === "small" ? "Free" : "Standard");

    this.cluster = new azure.containerservice.ManagedCluster(
      name,
      {
        resourceName: spec.stack,
        resourceGroupName: rg,
        location,
        kubernetesVersion: spec.k8sVersion,
        // AKS Standard. "Automatic" is never used (no privileged pods, no custom node config).
        sku: { name: "Base", tier },
        dnsPrefix: spec.stack,
        nodeResourceGroup: pulumi.interpolate`${rg}-nodes`,
        identity: {
          type: "UserAssigned",
          userAssignedIdentities: [this.identity.id],
        },
        enableRBAC: true,
        disableLocalAccounts: disableLocal,
        aadProfile: {
          managed: true,
          enableAzureRBAC: false,
          adminGroupObjectIDs: admins,
        },
        networkProfile: networkProfile(network),
        apiServerAccessProfile: this.privateCluster
          ? { enablePrivateCluster: true, enablePrivateClusterPublicFQDN: false }
          : {
              enablePrivateCluster: false,
              authorizedIPRanges: network.natIpAddress.apply((ip) => [...ranges, `${ip}/32`]),
            },
        oidcIssuerProfile: { enabled: true },
        securityProfile: { workloadIdentity: { enabled: true } },
        // Pin the version: no automatic Kubernetes upgrades; node images patched in place.
        autoUpgradeProfile: { upgradeChannel: "none", nodeOSUpgradeChannel: "NodeImage" },
        // No add-ons: no Azure Policy / Deployment Safeguards, no managed gateway or monitoring offering.
        addonProfiles: {},
        agentPoolProfiles: [
          {
            ...poolInputs(sys, { spec, subnetId: network.nodeSubnet.id, zones: spec.zones }),
            name: sysName,
          },
        ],
        tags,
      },
      {
        ...child,
        dependsOn: [netRole, network.nodeSubnet],
        ignoreChanges: ["agentPoolProfiles[0].count"],
      },
    );

    if (args.deletionProtection ?? spec.size !== "small") {
      new azure.authorization.ManagementLockByScope(
        `${name}-lock`,
        {
          scope: network.resourceGroup.id,
          level: "CanNotDelete",
          notes: "KubeClaw IaC deletion protection. Remove the lock before pulumi destroy.",
        },
        { ...child, dependsOn: [this.cluster] },
      );
    }

    this.registerOutputs({ clusterName: this.cluster.name });
  }
}
