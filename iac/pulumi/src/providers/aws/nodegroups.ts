/**
 * EKS managed node groups (Phase 4.3): one aws.eks.NodeGroup per NodePoolSpec, each with its own launch template.
 *
 * Conventions mirror providers/gcp/nodepools.ts:
 * - Labels from the spec (kubeclaw.ai/pool, kubeclaw.ai/capacity=spot).
 * - ONLY the transient startup taint startup-taint.cluster-autoscaler.kubernetes.io/kubeclaw-prep=pending:NoSchedule (removed by the node-prep
 *   DaemonSet, MATRIX-0.3 section 3); no persistent taints (MATRIX-0.3 section 4).
 * - Spot is opt-in via the spec (large only, min 0); the system group is never spot.
 *
 * Node OS: AL2023 by default (MATRIX-0.3 R9), Bottlerocket via `amiFamily`.
 * proxy_arp: MATRIX-0.3 chose the cross-cloud node-prep DaemonSet only, so no sysctl is set in user data.
 * User data exists for one reason: kubelet maxPods = 110. Subnet sizing in network.ts (4.1) assumes VPC CNI
 * prefix delegation with 110 pods per node, and with a custom launch template the EKS-computed max-pods
 * is not applied, so it is set explicitly (nodeadm NodeConfig on AL2023, settings TOML on Bottlerocket).
 *
 * IMDSv2 is required. Hop limit 1: the only IMDS consumers are host-network pods (aws-node, kube-proxy,
 * node-prep) and kubelet; workload pods must NOT reach node credentials. Pod Identity (not IMDS) serves
 * pod credentials. Raise `imdsHopLimit` only if a CNI change needs it.
 *
 * Autoscaling: managed node groups do not react to pending pods. Decision: Cluster Autoscaler (auto-discovery
 * by the k8s.io/cluster-autoscaler tags set below), installed by autoscaler.ts; Karpenter is rejected for v1.
 */
import * as aws from "@pulumi/aws";
import * as pulumi from "@pulumi/pulumi";
import type { ClusterSpec, NodePoolSpec, NodeTaint } from "../../types.js";
import type { EksCluster } from "./cluster.js";
import { AWS_DEFAULT_ROOT_VOLUME_TYPE, awsMachineType } from "./machines.js";
import { DEFAULT_MAX_PODS_PER_NODE, type AwsNetwork } from "./network.js";

export type AmiFamily = "al2023" | "bottlerocket";
export const AMI_TYPES: Record<AmiFamily, string> = {
  al2023: "AL2023_x86_64_STANDARD",
  bottlerocket: "BOTTLEROCKET_x86_64",
};

export const NODE_ROLE_POLICIES = [
  "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
  "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
  "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
] as const;
export const SSM_POLICY_ARN = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore";

const EFFECTS: Record<NodeTaint["effect"], string> = {
  NoSchedule: "NO_SCHEDULE",
  NoExecute: "NO_EXECUTE",
};

/** Launch-template user data (plain text, base64-encoded at the resource). Sets kubelet maxPods. */
export function nodeUserData(family: AmiFamily, maxPods = DEFAULT_MAX_PODS_PER_NODE): string {
  if (family === "bottlerocket") {
    return `[settings.kubernetes]\nmax-pods = ${maxPods}\n`;
  }
  return [
    "MIME-Version: 1.0",
    'Content-Type: multipart/mixed; boundary="KUBECLAW"',
    "",
    "--KUBECLAW",
    "Content-Type: application/node.eks.aws",
    "",
    "---",
    "apiVersion: node.eks.aws/v1alpha1",
    "kind: NodeConfig",
    "spec:",
    "  kubelet:",
    "    config:",
    `      maxPods: ${maxPods}`,
    "",
    "--KUBECLAW--",
    "",
  ].join("\n");
}

/** Stable, unique group names. Spot groups get a `-spot` suffix. */
export function groupNames(pools: NodePoolSpec[]): string[] {
  const seen = new Map<string, number>();
  return pools.map((p) => {
    const base = p.spot ? `${p.role}-spot` : p.role;
    const n = (seen.get(base) ?? 0) + 1;
    seen.set(base, n);
    return n === 1 ? base : `${base}-${n}`;
  });
}

export interface EksNodeGroupsArgs {
  spec: ClusterSpec;
  eks: EksCluster;
  network: AwsNetwork;
  /** Default al2023. */
  amiFamily?: AmiFamily;
  /** Attach AmazonSSMManagedInstanceCore to the node role. Default false. */
  enableSsm?: boolean;
  /** Default 1 (see header). */
  imdsHopLimit?: number;
  rootVolumeType?: string;
  maxPodsPerNode?: number;
}

export class EksNodeGroups extends pulumi.ComponentResource {
  public readonly nodeRole: aws.iam.Role;
  public readonly launchTemplates: aws.ec2.LaunchTemplate[];
  public readonly groups: aws.eks.NodeGroup[];

  constructor(name: string, args: EksNodeGroupsArgs, opts?: pulumi.ComponentResourceOptions) {
    super("kubeclaw:aws:EksNodeGroups", name, {}, opts);
    const { spec, eks, network } = args;
    const family = args.amiFamily ?? "al2023";
    const child = { parent: this };
    const tags = { ...spec.tags, "kubeclaw.ai/managed-by": "kubeclaw-iac" };

    this.nodeRole = new aws.iam.Role(
      `${name}-node-role`,
      {
        assumeRolePolicy: JSON.stringify({
          Version: "2012-10-17",
          Statement: [
            {
              Effect: "Allow",
              Principal: { Service: "ec2.amazonaws.com" },
              Action: "sts:AssumeRole",
            },
          ],
        }),
        managedPolicyArns: [...NODE_ROLE_POLICIES, ...(args.enableSsm ? [SSM_POLICY_ARN] : [])],
        tags,
      },
      child,
    );

    const userData = Buffer.from(nodeUserData(family, args.maxPodsPerNode)).toString("base64");
    const names = groupNames(spec.pools);
    this.launchTemplates = [];
    this.groups = spec.pools.map((p, i) => {
      const gname = names[i]!;
      const poolTags = { ...tags, "kubeclaw.ai/pool": p.role };
      const lt = new aws.ec2.LaunchTemplate(
        `${name}-${gname}-lt`,
        {
          namePrefix: `${spec.stack}-${gname}-`,
          userData,
          blockDeviceMappings: [
            {
              deviceName: family === "bottlerocket" ? "/dev/xvdb" : "/dev/xvda",
              ebs: {
                volumeSize: p.bootDiskGiB,
                volumeType: args.rootVolumeType ?? AWS_DEFAULT_ROOT_VOLUME_TYPE,
                encrypted: "true",
                deleteOnTermination: "true",
              },
            },
          ],
          metadataOptions: {
            httpEndpoint: "enabled",
            httpTokens: "required",
            httpPutResponseHopLimit: args.imdsHopLimit ?? 1,
          },
          tagSpecifications: [
            { resourceType: "instance", tags: { ...poolTags, Name: `${spec.stack}-${gname}` } },
            { resourceType: "volume", tags: poolTags },
          ],
          tags: poolTags,
        },
        child,
      );
      this.launchTemplates.push(lt);
      return new aws.eks.NodeGroup(
        `${name}-${gname}`,
        {
          clusterName: eks.cluster.name,
          nodeGroupName: `${spec.stack}-${gname}`,
          nodeRoleArn: this.nodeRole.arn,
          subnetIds: network.privateSubnets.map((s) => s.id),
          version: spec.k8sVersion,
          amiType: AMI_TYPES[family],
          capacityType: p.spot ? "SPOT" : "ON_DEMAND",
          instanceTypes: [awsMachineType(p.vcpu, p.memoryGiB)],
          launchTemplate: { id: lt.id, version: pulumi.interpolate`${lt.latestVersion}` },
          scalingConfig: { minSize: p.minNodes, maxSize: p.maxNodes, desiredSize: p.minNodes },
          updateConfig: { maxUnavailable: 1 },
          labels: { ...p.labels },
          taints: p.taints.map((t) => ({ key: t.key, value: t.value, effect: EFFECTS[t.effect] })),
          tags: {
            ...poolTags,
            // Cluster Autoscaler auto-discovery (autoscaler.ts).
            "k8s.io/cluster-autoscaler/enabled": "true",
            [`k8s.io/cluster-autoscaler/${spec.stack}`]: "owned",
          },
        },
        {
          ...child,
          dependsOn: [eks, ...Object.values(eks.addons)],
          // The autoscaler owns desiredSize after creation.
          ignoreChanges: ["scalingConfig.desiredSize"],
        },
      );
    });

    this.registerOutputs({ groupNames: this.groups.map((g) => g.nodeGroupName) });
  }
}
