import * as k8s from "@pulumi/kubernetes";
import * as pulumi from "@pulumi/pulumi";
import type { AwsConfig } from "../../config.js";
import type { CloudProvider, ClusterResult, ClusterSpec } from "../../types.js";
import { ClusterAutoscaler } from "./autoscaler.js";
import { EksCluster, type EksClusterArgs } from "./cluster.js";
import { eksContextName, eksKubeconfig } from "./kubeconfig.js";
import { awsMachineType } from "./machines.js";
import { AwsNetwork, type AwsNetworkArgs } from "./network.js";
import { EksNodeGroups, type EksNodeGroupsArgs } from "./nodegroups.js";
import { S3_CA_ROOTS_PEM } from "./ca-roots.js";
import { S3ObjectStore, type S3ObjectStoreArgs } from "./objectstore.js";

/** EBS CSI default StorageClass (gp3). MATRIX-0.3. */
export const EKS_DEFAULT_STORAGE_CLASS = "gp3";
export const EKS_STORAGE_PROVISIONER = "ebs.csi.aws.com";
export const EKS_STORAGE_PARAMETERS = { type: "gp3", encrypted: "true" };
/** EKS ships an in-tree `gp2` default class that must be demoted so exactly one default remains. */
export const EKS_DEMOTE_DEFAULTS = ["gp2"];
/** Default CA bundle for s3.<region>.amazonaws.com: Amazon Trust Services roots (see ca-roots.ts). */
export const S3_CA_DEFAULT = S3_CA_ROOTS_PEM;

export interface AwsProviderOptions {
  accountId?: string;
  adminPrincipalArn?: string;
  network?: Pick<AwsNetworkArgs, "vpcCidr">;
  cluster?: Pick<
    EksClusterArgs,
    | "logTypes"
    | "endpointPublicAccess"
    | "endpointPrivateAccess"
    | "publicAccessCidrs"
    | "addonVersions"
    | "deletionProtection"
  >;
  nodeGroups?: Pick<EksNodeGroupsArgs, "amiFamily">;
  objectStore?: Omit<S3ObjectStoreArgs, "spec" | "accountId">;
}

/** Maps validated stack config onto provider options. */
export function awsOptionsFromConfig(a: AwsConfig): AwsProviderOptions {
  return {
    accountId: a.accountId,
    adminPrincipalArn: a.adminPrincipalArn,
    network: { vpcCidr: a.vpcCidr },
    cluster: {
      logTypes: a.logTypes,
      endpointPublicAccess: a.endpointPublicAccess,
      endpointPrivateAccess: a.endpointPrivateAccess,
      publicAccessCidrs: a.endpointAccessCidrs,
      addonVersions: a.addonVersions,
      deletionProtection: a.deletionProtection,
    },
    nodeGroups: { amiFamily: a.amiFamily },
    objectStore: { bucketName: a.bucketName, kmsKeyArn: a.kmsKeyArn },
  };
}

export function createAwsProvider(options: AwsProviderOptions = {}): CloudProvider {
  return {
    id: "aws",
    machineType(pool) {
      return awsMachineType(pool.vcpu, pool.memoryGiB);
    },
    provision(spec: ClusterSpec, opts?: pulumi.ComponentResourceOptions): ClusterResult {
      const { accountId, adminPrincipalArn } = options;
      if (!accountId || !adminPrincipalArn)
        throw new Error(
          "AWS provider needs aws.accountId and aws.adminPrincipalArn (stack config)",
        );
      // AZs are explicit (validated in config: 1 for small, 3 otherwise): a lookup is async and
      // would make offline previews depend on credentials.
      const network = new AwsNetwork(
        `${spec.stack}-net`,
        {
          ...options.network,
          size: spec.size,
          azs: spec.zones,
          clusterName: spec.stack,
          tags: spec.tags,
        },
        opts,
      );
      const eks = new EksCluster(
        `${spec.stack}-eks`,
        { ...options.cluster, spec, network, adminPrincipalArn },
        opts,
      );
      const groups = new EksNodeGroups(
        `${spec.stack}-pools`,
        { ...options.nodeGroups, spec, eks, network },
        opts,
      );
      const store = new S3ObjectStore(
        `${spec.stack}-objstore`,
        { ...options.objectStore, spec, accountId },
        opts,
      );
      const context = eksContextName(spec.region, accountId, spec.stack);
      const kubeconfig = eksKubeconfig({
        context,
        clusterName: spec.stack,
        region: spec.region,
        endpoint: eks.cluster.endpoint,
        caCertificate: eks.cluster.certificateAuthority.data,
      });
      // The provider waits for the CNI/CSI add-ons and the node groups, so baseline resources get nodes.
      const k8sProvider = new k8s.Provider(
        `${spec.stack}-eks`,
        { kubeconfig, context },
        { ...opts, dependsOn: [groups, ...Object.values(eks.addons)] },
      );
      // IaC-owned cluster infra (ADR-IAC-006), not a KubeClaw component.
      new ClusterAutoscaler(
        `${spec.stack}-autoscaler`,
        { spec, eks, groups, accountId, k8sProvider },
        opts,
      );
      return {
        clusterName: eks.cluster.name,
        kubeconfig,
        k8sProvider,
        cni: "vpc-cni-strict",
        defaultStorageClass: EKS_DEFAULT_STORAGE_CLASS,
        objectStore: store.result,
      };
    },
  };
}

/** Unconfigured default (registry placeholder): provision() fails until config is supplied. */
export const awsProvider: CloudProvider = createAwsProvider();
