/**
 * Cluster Autoscaler on EKS (ADR-IAC-006). IaC-owned cluster infrastructure, NOT a KubeClaw component:
 * managed node groups do not react to pending pods, so the worker groups (min 0 for spot) need it.
 *
 * Versions (verified 2026-12-08):
 * - Helm chart `cluster-autoscaler` 9.61.0, appVersion 1.37.0, from https://kubernetes.github.io/autoscaler
 *   (https://kubernetes.github.io/autoscaler/index.yaml; release tag cluster-autoscaler-chart-9.61.0 at
 *   https://github.com/kubernetes/autoscaler/releases).
 * - Image registry.k8s.io/autoscaling/cluster-autoscaler:v1.37.0 (GitHub release cluster-autoscaler-1.37.0, 2026-11-06).
 *   The autoscaler minor matches the cluster minor (K8s 1.37), per the project's version-skew guidance
 *   https://github.com/kubernetes/autoscaler/blob/master/cluster-autoscaler/README.md#releases.
 *
 * Identity: EKS Pod Identity (not IRSA, not node role). The role trusts pods.eks.amazonaws.com and is bound to
 * kube-system/cluster-autoscaler. Permissions follow
 * https://github.com/kubernetes/autoscaler/blob/master/cluster-autoscaler/cloudprovider/aws/README.md :
 * read-only describe calls on "*", and the two mutating calls limited to this stack's node group ASGs
 * (eks-<nodegroup>-*) AND the `k8s.io/cluster-autoscaler/<stack>=owned` tag set in nodegroups.ts.
 *
 * Auto-discovery uses those same tags (autoDiscovery.clusterName = the stack name).
 * The transient startup taint (sizes.ts) uses the `startup-taint.cluster-autoscaler.kubernetes.io/` prefix so
 * the autoscaler ignores it when building node templates (scale-from-zero).
 */
import * as aws from "@pulumi/aws";
import * as k8s from "@pulumi/kubernetes";
import * as pulumi from "@pulumi/pulumi";
import type { ClusterSpec } from "../../types.js";
import type { EksCluster } from "./cluster.js";
import { groupNames, type EksNodeGroups } from "./nodegroups.js";

export const CLUSTER_AUTOSCALER_CHART_VERSION = "9.61.0";
export const CLUSTER_AUTOSCALER_IMAGE_TAG = "v1.37.0";
export const CLUSTER_AUTOSCALER_REPO = "https://kubernetes.github.io/autoscaler";
export const CLUSTER_AUTOSCALER_NAMESPACE = "kube-system";
export const CLUSTER_AUTOSCALER_SERVICE_ACCOUNT = "cluster-autoscaler";
export const CLUSTER_AUTOSCALER_RELEASE = "cluster-autoscaler";

/** Read-only describe actions (cannot be resource-scoped by AWS). */
export const AUTOSCALER_READ_ACTIONS = [
  "autoscaling:DescribeAutoScalingGroups",
  "autoscaling:DescribeAutoScalingInstances",
  "autoscaling:DescribeLaunchConfigurations",
  "autoscaling:DescribeScalingActivities",
  "autoscaling:DescribeTags",
  "ec2:DescribeImages",
  "ec2:DescribeInstanceTypes",
  "ec2:DescribeLaunchTemplateVersions",
  "ec2:GetInstanceTypesFromInstanceRequirements",
  "eks:DescribeNodegroup",
] as const;
export const AUTOSCALER_WRITE_ACTIONS = [
  "autoscaling:SetDesiredCapacity",
  "autoscaling:TerminateInstanceInAutoScalingGroup",
] as const;

/** IAM policy document for the autoscaler (pure, unit-testable). */
export function autoscalerPolicy(args: {
  stack: string;
  region: string;
  accountId: string;
  groupNames: string[];
}): { Version: string; Statement: Record<string, unknown>[] } {
  const { stack, region, accountId } = args;
  return {
    Version: "2012-10-17",
    Statement: [
      { Sid: "Read", Effect: "Allow", Action: [...AUTOSCALER_READ_ACTIONS], Resource: "*" },
      {
        Sid: "ScaleOwnNodeGroups",
        Effect: "Allow",
        Action: [...AUTOSCALER_WRITE_ACTIONS],
        // Managed node group ASGs are named eks-<nodeGroupName>-<uuid>.
        Resource: args.groupNames.map(
          (g) =>
            `arn:aws:autoscaling:${region}:${accountId}:autoScalingGroup:*:autoScalingGroupName/eks-${stack}-${g}-*`,
        ),
        Condition: {
          StringEquals: { [`aws:ResourceTag/k8s.io/cluster-autoscaler/${stack}`]: "owned" },
        },
      },
    ],
  };
}

/** Helm values for the chart (pure, unit-testable). */
export function autoscalerValues(args: { stack: string; region: string }): Record<string, unknown> {
  return {
    cloudProvider: "aws",
    awsRegion: args.region,
    autoDiscovery: { clusterName: args.stack },
    image: { tag: CLUSTER_AUTOSCALER_IMAGE_TAG },
    rbac: {
      serviceAccount: { create: true, name: CLUSTER_AUTOSCALER_SERVICE_ACCOUNT },
    },
    extraArgs: {
      "balance-similar-node-groups": true,
      "skip-nodes-with-system-pods": false,
      expander: "least-waste",
    },
    resources: {
      requests: { cpu: "100m", memory: "300Mi" },
      limits: { memory: "600Mi" },
    },
  };
}

export interface ClusterAutoscalerArgs {
  spec: ClusterSpec;
  eks: EksCluster;
  groups: EksNodeGroups;
  accountId: string;
  k8sProvider: k8s.Provider;
}

export class ClusterAutoscaler extends pulumi.ComponentResource {
  public readonly role: aws.iam.Role;
  public readonly association: aws.eks.PodIdentityAssociation;
  public readonly release: k8s.helm.v3.Release;

  constructor(name: string, args: ClusterAutoscalerArgs, opts?: pulumi.ComponentResourceOptions) {
    super("kubeclaw:aws:ClusterAutoscaler", name, {}, opts);
    const { spec, eks, groups } = args;
    const child = { parent: this };
    const tags = { ...spec.tags, "kubeclaw.ai/managed-by": "kubeclaw-iac" };

    this.role = new aws.iam.Role(
      `${name}-role`,
      {
        assumeRolePolicy: JSON.stringify({
          Version: "2012-10-17",
          Statement: [
            {
              Effect: "Allow",
              Principal: { Service: "pods.eks.amazonaws.com" },
              Action: ["sts:AssumeRole", "sts:TagSession"],
            },
          ],
        }),
        tags,
      },
      child,
    );
    new aws.iam.RolePolicy(
      `${name}-policy`,
      {
        role: this.role.id,
        policy: JSON.stringify(
          autoscalerPolicy({
            stack: spec.stack,
            region: spec.region,
            accountId: args.accountId,
            groupNames: groupNames(spec.pools),
          }),
        ),
      },
      child,
    );
    this.association = new aws.eks.PodIdentityAssociation(
      `${name}-assoc`,
      {
        clusterName: eks.cluster.name,
        namespace: CLUSTER_AUTOSCALER_NAMESPACE,
        serviceAccount: CLUSTER_AUTOSCALER_SERVICE_ACCOUNT,
        roleArn: this.role.arn,
        tags,
      },
      { ...child, dependsOn: [eks.addons["eks-pod-identity-agent"]] },
    );
    this.release = new k8s.helm.v3.Release(
      `${name}-release`,
      {
        name: CLUSTER_AUTOSCALER_RELEASE,
        chart: "cluster-autoscaler",
        version: CLUSTER_AUTOSCALER_CHART_VERSION,
        repositoryOpts: { repo: CLUSTER_AUTOSCALER_REPO },
        namespace: CLUSTER_AUTOSCALER_NAMESPACE,
        values: autoscalerValues({ stack: spec.stack, region: spec.region }),
        atomic: true,
        timeout: 600,
      },
      {
        ...child,
        provider: args.k8sProvider,
        dependsOn: [this.association, groups],
      },
    );
    this.registerOutputs({ release: this.release.name });
  }
}
