/**
 * Shared helpers. Policies match on Pulumi type tokens (strings) instead of importing the provider
 * SDK classes, which keeps the pack light and lets tests build fake resources.
 */
import type { ReportViolation, ResourceValidationArgs } from "@pulumi/policy";

export type Props = Record<string, unknown>;

export const T = {
  gkeCluster: "gcp:container/cluster:Cluster",
  gkeNodePool: "gcp:container/nodePool:NodePool",
  gcsBucket: "gcp:storage/bucket:Bucket",
  gcsBucketIamMember: "gcp:storage/bucketIAMMember:BucketIAMMember",
  gcsBucketIamBinding: "gcp:storage/bucketIAMBinding:BucketIAMBinding",
  eksCluster: "aws:eks/cluster:Cluster",
  eksFargate: "aws:eks/fargateProfile:FargateProfile",
  eksAddon: "aws:eks/addon:Addon",
  eksNodeGroup: "aws:eks/nodeGroup:NodeGroup",
  s3Bucket: "aws:s3/bucket:Bucket",
  s3BucketV2: "aws:s3/bucketV2:BucketV2",
  s3PublicAccessBlock: "aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock",
  s3Sse:
    "aws:s3/bucketServerSideEncryptionConfigurationV2:BucketServerSideEncryptionConfigurationV2",
  s3Policy: "aws:s3/bucketPolicy:BucketPolicy",
  azStorageAccount: "azure-native:storage:StorageAccount",
  azBlobContainer: "azure-native:storage:BlobContainer",
  aksCluster: "azure-native:containerservice:ManagedCluster",
  aksAgentPool: "azure-native:containerservice:AgentPool",
} as const;

/** Resource-level validator restricted to one Pulumi type token. */
export function ofType(
  type: string,
  validate: (props: Props, args: ResourceValidationArgs, report: ReportViolation) => void,
) {
  return (args: ResourceValidationArgs, report: ReportViolation): void => {
    if (args.type === type) {
      validate(args.props as Props, args, report);
    }
  };
}

export function asRecord(v: unknown): Props | undefined {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Props) : undefined;
}

/** Parses "1.37", "1.37.2-gke.100", "v1.36.x" into [major, minor]. */
export function parseMinor(version: unknown): [number, number] | undefined {
  if (typeof version !== "string") return undefined;
  const m = /^v?(\d+)\.(\d+)/.exec(version.trim());
  return m ? [Number(m[1]), Number(m[2])] : undefined;
}
