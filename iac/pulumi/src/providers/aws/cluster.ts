/**
 * EKS control plane, access, managed add-ons (Phase 4.2). Node groups come in 4.3.
 *
 * Preflight facts satisfied here (OVERVIEW sections 3 and 4):
 *  - K8s 1.37 (EKS cannot toggle beta APIs, so 1.34 to 1.36 is rejected by `k8s-version-floor`).
 *  - Enforcing CNI per ADR-IAC-004: `vpc-cni` managed add-on with `enableNetworkPolicy: "true"` and
 *    `NETWORK_POLICY_ENFORCING_MODE=strict`. Prefix delegation (ENABLE_PREFIX_DELEGATION=true,
 *    WARM_PREFIX_TARGET=1) matches the /19 subnet sizing of network.ts; the 110 max pods per node cap
 *    is a kubelet setting applied on the node groups in 4.3. Cilium (ADR-IAC-004 fallback) is NOT
 *    installed: the ADR picked VPC CNI. Switch only if the 4.6 negative egress probe fails.
 *  - Default CSI driver: `aws-ebs-csi-driver` add-on with a Pod Identity role (gp3 default class: baseline).
 *  - Workload identity: `eks-pod-identity-agent` add-on.
 *  - Access entries only (authenticationMode API); no aws-auth ConfigMap.
 *
 * Deliberately NOT set: Fargate profiles, EKS Auto Mode (no privileged pods / sysctl guarantee),
 * any managed Agent Substrate / gateway offering.
 */
import * as aws from "@pulumi/aws";
import * as pulumi from "@pulumi/pulumi";
import type { ClusterSpec } from "../../types.js";
import type { AwsNetwork } from "./network.js";

export const CLUSTER_ADMIN_POLICY_ARN =
  "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy";
export const ALL_LOG_TYPES = [
  "api",
  "audit",
  "authenticator",
  "controllerManager",
  "scheduler",
] as const;
export const DEFAULT_LOG_TYPES = ["api", "audit", "authenticator"] as const;
export const EBS_CSI_SERVICE_ACCOUNT = "ebs-csi-controller-sa";
export const EBS_CSI_POLICY_ARN = "arn:aws:iam::aws:policy/service-role/AmazonEBSCSIDriverPolicy";

/**
 * Pinned managed add-on versions for K8s 1.37.
 * VERIFIED 2026-12-08 against the AWS docs version tables:
 *   vpc-cni     https://docs.aws.amazon.com/eks/latest/userguide/managing-vpc-cni.html
 *   coredns     https://docs.aws.amazon.com/eks/latest/userguide/managing-coredns.html
 *   kube-proxy  https://docs.aws.amazon.com/eks/latest/userguide/managing-kube-proxy.html
 * UNVERIFIED (no 1.37 row in AWS docs): aws-ebs-csi-driver, eks-pod-identity-agent. Phase 4.6 must
 * confirm them with `aws eks describe-addon-versions --kubernetes-version 1.37 --addon-name <name>`.
 * Override any of them via `aws.addonVersions` stack config.
 */
export const DEFAULT_ADDON_VERSIONS = {
  "vpc-cni": "v1.23.2-eksbuild.12",
  coredns: "v1.14.7-eksbuild.35",
  "kube-proxy": "v1.37.0-eksbuild.39",
  "aws-ebs-csi-driver": "v1.53.0-eksbuild.1",
  "eks-pod-identity-agent": "v1.3.10-eksbuild.1",
} as const;
export type AddonName = keyof typeof DEFAULT_ADDON_VERSIONS;

/** Env for the vpc-cni add-on: prefix delegation sized for network.ts, strict NetworkPolicy (ADR-IAC-004). */
export function vpcCniConfiguration(): {
  enableNetworkPolicy: "true";
  env: Record<string, string>;
} {
  return {
    enableNetworkPolicy: "true",
    env: {
      NETWORK_POLICY_ENFORCING_MODE: "strict",
      ENABLE_PREFIX_DELEGATION: "true",
      WARM_PREFIX_TARGET: "1",
    },
  };
}

export interface EksClusterArgs {
  spec: ClusterSpec;
  network: AwsNetwork;
  /** IAM principal ARN (user/role) that gets cluster-admin. Required: the creator is not auto-admin. */
  adminPrincipalArn: string;
  /** Control-plane log types. Default api, audit, authenticator. Empty array disables logging. */
  logTypes?: readonly string[];
  /** Default true. */
  endpointPublicAccess?: boolean;
  /** Default true: nodes reach the API privately even with the public endpoint on. */
  endpointPrivateAccess?: boolean;
  /** CIDRs allowed on the public endpoint. Required (non-empty, no 0.0.0.0/0) when the public endpoint is on. */
  publicAccessCidrs?: string[];
  /** Override pinned add-on versions. */
  addonVersions?: Partial<Record<AddonName, string>>;
  /** Default: on for medium/large. */
  deletionProtection?: boolean;
}

export class EksCluster extends pulumi.ComponentResource {
  public readonly cluster: aws.eks.Cluster;
  public readonly kmsKey: aws.kms.Key;
  public readonly addons: Record<AddonName, aws.eks.Addon>;
  public readonly ebsCsiRole: aws.iam.Role;

  constructor(name: string, args: EksClusterArgs, opts?: pulumi.ComponentResourceOptions) {
    super("kubeclaw:aws:EksCluster", name, {}, opts);
    const { spec, network } = args;
    const child = { parent: this };
    const tags = { ...spec.tags, "kubeclaw.ai/managed-by": "kubeclaw-iac" };
    const versions = { ...DEFAULT_ADDON_VERSIONS, ...args.addonVersions };

    this.kmsKey = new aws.kms.Key(
      `${name}-secrets-key`,
      {
        description: `${spec.stack} EKS secrets envelope encryption`,
        enableKeyRotation: true,
        deletionWindowInDays: 7,
        tags,
      },
      child,
    );

    const clusterRole = new aws.iam.Role(
      `${name}-cluster-role`,
      {
        assumeRolePolicy: JSON.stringify({
          Version: "2012-10-17",
          Statement: [
            {
              Effect: "Allow",
              Principal: { Service: "eks.amazonaws.com" },
              Action: ["sts:AssumeRole", "sts:TagSession"],
            },
          ],
        }),
        managedPolicyArns: ["arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"],
        tags,
      },
      child,
    );

    const publicOn = args.endpointPublicAccess ?? true;
    if (publicOn) {
      if (!args.publicAccessCidrs?.length) {
        throw new Error(
          "EKS public endpoint requires explicit publicAccessCidrs (or set endpointPublicAccess=false)",
        );
      }
      if (args.publicAccessCidrs.includes("0.0.0.0/0")) {
        throw new Error("publicAccessCidrs must not contain 0.0.0.0/0");
      }
    }

    this.cluster = new aws.eks.Cluster(
      name,
      {
        name: spec.stack,
        version: spec.k8sVersion,
        roleArn: clusterRole.arn,
        // Access entries only. The creator is not made admin implicitly; the explicit entry below is.
        accessConfig: {
          authenticationMode: "API",
          bootstrapClusterCreatorAdminPermissions: false,
        },
        // Managed add-ons below own CNI/DNS/proxy; no default self-managed copies to fight over.
        bootstrapSelfManagedAddons: false,
        vpcConfig: {
          subnetIds: network.privateSubnets.map((s) => s.id),
          endpointPublicAccess: publicOn,
          endpointPrivateAccess: args.endpointPrivateAccess ?? true,
          publicAccessCidrs: publicOn ? args.publicAccessCidrs : undefined,
        },
        encryptionConfig: {
          provider: { keyArn: this.kmsKey.arn },
          resources: ["secrets"],
        },
        enabledClusterLogTypes: [...(args.logTypes ?? DEFAULT_LOG_TYPES)],
        deletionProtection: args.deletionProtection ?? spec.size !== "small",
        // No computeConfig: EKS Auto Mode is never enabled. No Fargate profiles anywhere.
        tags,
      },
      { ...child, dependsOn: [network] },
    );

    const adminEntry = new aws.eks.AccessEntry(
      `${name}-admin-entry`,
      {
        clusterName: this.cluster.name,
        principalArn: args.adminPrincipalArn,
        type: "STANDARD",
        tags,
      },
      child,
    );
    new aws.eks.AccessPolicyAssociation(
      `${name}-admin-policy`,
      {
        clusterName: this.cluster.name,
        principalArn: args.adminPrincipalArn,
        policyArn: CLUSTER_ADMIN_POLICY_ARN,
        accessScope: { type: "cluster" },
      },
      { ...child, dependsOn: [adminEntry] },
    );

    this.ebsCsiRole = new aws.iam.Role(
      `${name}-ebs-csi-role`,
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
        managedPolicyArns: [EBS_CSI_POLICY_ARN],
        tags,
      },
      child,
    );

    const addon = (
      addonName: AddonName,
      extra: Partial<aws.eks.AddonArgs> = {},
      dependsOn: pulumi.Resource[] = [],
    ): aws.eks.Addon =>
      new aws.eks.Addon(
        `${name}-${addonName}`,
        {
          clusterName: this.cluster.name,
          addonName,
          addonVersion: versions[addonName],
          resolveConflictsOnCreate: "OVERWRITE",
          resolveConflictsOnUpdate: "OVERWRITE",
          tags,
          ...extra,
        },
        { ...child, dependsOn: [adminEntry, ...dependsOn] },
      );

    const podIdentity = addon("eks-pod-identity-agent");
    // No nodes exist yet (4.3), so add-ons that need pods must not block create on ACTIVE health.
    const vpcCni = addon("vpc-cni", {
      configurationValues: JSON.stringify(vpcCniConfiguration()),
    });
    const coredns = addon("coredns", {}, [vpcCni]);
    const kubeProxy = addon("kube-proxy");
    const ebsCsi = addon(
      "aws-ebs-csi-driver",
      {
        podIdentityAssociations: [
          { roleArn: this.ebsCsiRole.arn, serviceAccount: EBS_CSI_SERVICE_ACCOUNT },
        ],
      },
      [podIdentity],
    );
    this.addons = {
      "vpc-cni": vpcCni,
      coredns,
      "kube-proxy": kubeProxy,
      "aws-ebs-csi-driver": ebsCsi,
      "eks-pod-identity-agent": podIdentity,
    };

    this.registerOutputs({ clusterName: this.cluster.name });
  }
}
