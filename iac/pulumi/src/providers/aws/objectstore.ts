/**
 * S3 object store (Phase 4.4): private bucket + dedicated IAM user + static access key.
 *
 * - Endpoint https://s3.<region>.amazonaws.com, path-style (KubeClaw's client is path-style only).
 * - Credentials are static keys (HANDOFF-CONTRACT section 4: ambient IAM / Pod Identity is not available to the
 *   client, upstream ask U3), so a dedicated IAM user + access key; accessKey/secretKey are Pulumi secrets only.
 *   Key rotation is a follow-up (out of scope).
 * - The user gets an inline policy scoped to the handoff prefix only (HANDOFF-CONTRACT section 5), no wildcard resources.
 * - Bucket name is globally unique in S3: the default carries an account-id suffix; override with `bucketName` if it still collides.
 */
import * as aws from "@pulumi/aws";
import * as pulumi from "@pulumi/pulumi";
import type { ClusterSpec, ObjectStoreResult } from "../../types.js";

/** Regional S3 endpoint (HTTPS, no path). Path-style addressing is used against it. */
export const s3Endpoint = (region: string): string => `https://s3.${region}.amazonaws.com`;
export const DEFAULT_NONCURRENT_RETENTION_DAYS = 30;
/** Same default as baseline/handoff.ts. */
export const DEFAULT_OBJECT_PREFIX = "kubeclaw/snapshots/";

/** `kubeclaw-<stack>-snapshots[-<accountId>]`, truncated so the account suffix survives (63 char limit). */
export function defaultBucketName(stack: string, accountId?: string): string {
  const suffix = accountId ? `-${accountId}` : "";
  return `kubeclaw-${stack}-snapshots`.slice(0, 63 - suffix.length) + suffix;
}

export interface S3ObjectStoreArgs {
  spec: ClusterSpec;
  /** Override the generated bucket name (S3 names are global). */
  bucketName?: string;
  /** AWS account id: suffixed onto the default bucket name to avoid global collisions. */
  accountId?: string;
  /** Key prefix the IAM user is confined to (HANDOFF-CONTRACT section 5). Must match the handoff prefix. */
  prefix?: string;
  /** Days to keep noncurrent object versions. Default 30. */
  noncurrentRetentionDays?: number;
  /** Opt-in: delete LIVE objects older than this many days (1 to 90). Unset by default (no live-object expiry). */
  retentionDays?: number;
  /** Allow `pulumi destroy` to delete a non-empty bucket. Default: true for size small, false for medium/large. */
  forceDestroy?: boolean;
  /** Optional KMS key ARN for SSE-KMS. Default SSE-S3 (AES256). */
  kmsKeyArn?: string;
}

export class S3ObjectStore extends pulumi.ComponentResource {
  public readonly bucket: aws.s3.BucketV2;
  public readonly publicAccessBlock: aws.s3.BucketPublicAccessBlock;
  public readonly ownership: aws.s3.BucketOwnershipControls;
  public readonly encryption: aws.s3.BucketServerSideEncryptionConfigurationV2;
  public readonly versioning: aws.s3.BucketVersioningV2;
  public readonly lifecycle: aws.s3.BucketLifecycleConfigurationV2;
  public readonly bucketPolicy: aws.s3.BucketPolicy;
  public readonly user: aws.iam.User;
  public readonly userPolicy: aws.iam.UserPolicy;
  public readonly accessKey: aws.iam.AccessKey;
  public readonly result: ObjectStoreResult;

  constructor(name: string, args: S3ObjectStoreArgs, opts?: pulumi.ComponentResourceOptions) {
    super("kubeclaw:aws:S3ObjectStore", name, {}, opts);
    const { spec } = args;
    const noncurrentDays = args.noncurrentRetentionDays ?? DEFAULT_NONCURRENT_RETENTION_DAYS;
    const retentionDays = args.retentionDays;
    if (
      retentionDays !== undefined &&
      (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 90)
    )
      throw new Error(`retentionDays must be an integer in 1..90, got ${retentionDays}`);
    if (!Number.isInteger(noncurrentDays) || noncurrentDays < 1)
      throw new Error(`noncurrentRetentionDays must be a positive integer, got ${noncurrentDays}`);

    const bucketName = (args.bucketName ?? defaultBucketName(spec.stack, args.accountId))
      .toLowerCase()
      .slice(0, 63);
    // Built from the (known) name, not bucket.arn, so policy documents resolve during preview and
    // the policy pack can evaluate them offline.
    const bucketArn = `arn:aws:s3:::${bucketName}`;
    const prefix = args.prefix ?? DEFAULT_OBJECT_PREFIX;
    if (!prefix.endsWith("/") || prefix.startsWith("/"))
      throw new Error(`prefix must end with '/' and not start with '/', got '${prefix}'`);
    const child = { parent: this };

    this.bucket = new aws.s3.BucketV2(
      `${name}-bucket`,
      {
        bucket: bucketName,
        forceDestroy: args.forceDestroy ?? spec.size === "small",
        tags: spec.tags,
      },
      child,
    );

    this.publicAccessBlock = new aws.s3.BucketPublicAccessBlock(
      `${name}-pab`,
      {
        bucket: this.bucket.id,
        blockPublicAcls: true,
        blockPublicPolicy: true,
        ignorePublicAcls: true,
        restrictPublicBuckets: true,
      },
      child,
    );

    this.ownership = new aws.s3.BucketOwnershipControls(
      `${name}-ownership`,
      { bucket: this.bucket.id, rule: { objectOwnership: "BucketOwnerEnforced" } },
      child,
    );

    this.encryption = new aws.s3.BucketServerSideEncryptionConfigurationV2(
      `${name}-sse`,
      {
        bucket: this.bucket.id,
        rules: [
          {
            applyServerSideEncryptionByDefault: args.kmsKeyArn
              ? { sseAlgorithm: "aws:kms", kmsMasterKeyId: args.kmsKeyArn }
              : { sseAlgorithm: "AES256" },
            ...(args.kmsKeyArn ? { bucketKeyEnabled: true } : {}),
          },
        ],
      },
      child,
    );

    this.versioning = new aws.s3.BucketVersioningV2(
      `${name}-versioning`,
      { bucket: this.bucket.id, versioningConfiguration: { status: "Enabled" } },
      child,
    );

    this.lifecycle = new aws.s3.BucketLifecycleConfigurationV2(
      `${name}-lifecycle`,
      {
        bucket: this.bucket.id,
        rules: [
          {
            id: "noncurrent-versions",
            status: "Enabled",
            filter: {},
            noncurrentVersionExpiration: { noncurrentDays },
          },
          {
            id: "abort-incomplete-multipart",
            status: "Enabled",
            filter: {},
            abortIncompleteMultipartUpload: { daysAfterInitiation: 1 },
          },
          ...(retentionDays === undefined
            ? []
            : [
                {
                  id: "live-object-expiry",
                  status: "Enabled",
                  filter: {},
                  expiration: { days: retentionDays },
                },
              ]),
        ],
      },
      { parent: this, dependsOn: [this.versioning] },
    );

    const policyDoc = JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        {
          Sid: "DenyInsecureTransport",
          Effect: "Deny",
          Principal: "*",
          Action: "s3:*",
          Resource: [bucketArn, `${bucketArn}/*`],
          Condition: { Bool: { "aws:SecureTransport": "false" } },
        },
      ],
    });
    this.bucketPolicy = new aws.s3.BucketPolicy(
      `${name}-policy`,
      { bucket: this.bucket.id, policy: policyDoc },
      { parent: this, dependsOn: [this.publicAccessBlock] },
    );

    // Dedicated principal, least privilege: object actions on bucket/<prefix>* and list (s3:prefix-conditioned) on the bucket only.
    this.user = new aws.iam.User(
      `${name}-user`,
      { name: `kubeclaw-${spec.stack}-objstore`.slice(0, 64), tags: spec.tags },
      child,
    );

    this.userPolicy = new aws.iam.UserPolicy(
      `${name}-user-policy`,
      {
        user: this.user.name,
        policy: JSON.stringify({
          Version: "2012-10-17",
          Statement: [
            {
              Sid: "BucketList",
              Effect: "Allow",
              Action: ["s3:ListBucket", "s3:ListBucketMultipartUploads"],
              Resource: [bucketArn],
              Condition: { StringLike: { "s3:prefix": [`${prefix}*`] } },
            },
            {
              Sid: "BucketLocation",
              Effect: "Allow",
              Action: ["s3:GetBucketLocation"],
              Resource: [bucketArn],
            },
            {
              Sid: "ObjectRW",
              Effect: "Allow",
              Action: [
                "s3:GetObject",
                "s3:PutObject",
                "s3:DeleteObject",
                "s3:AbortMultipartUpload",
                "s3:ListMultipartUploadParts",
              ],
              Resource: [`${bucketArn}/${prefix}*`],
            },
            ...(args.kmsKeyArn
              ? [
                  {
                    Sid: "KmsUse",
                    Effect: "Allow",
                    Action: ["kms:GenerateDataKey", "kms:Decrypt"],
                    Resource: [args.kmsKeyArn],
                  },
                ]
              : []),
          ],
        }),
      },
      child,
    );

    this.accessKey = new aws.iam.AccessKey(`${name}-key`, { user: this.user.name }, child);

    // Secret carrier: both keys stay secret in state and in stack outputs.
    const credentials = pulumi.secret(
      pulumi
        .all([this.accessKey.id, this.accessKey.secret])
        .apply(([accessKey, secretKey]): Record<string, string> => ({ accessKey, secretKey })),
    );

    this.result = {
      endpoint: pulumi.output(s3Endpoint(spec.region)),
      bucket: this.bucket.bucket,
      region: pulumi.output(spec.region),
      pathStyle: true,
      credentials,
    };
    this.registerOutputs({ bucket: this.bucket.bucket });
  }
}

export function provisionS3ObjectStore(
  spec: ClusterSpec,
  options: Omit<S3ObjectStoreArgs, "spec"> = {},
  opts?: pulumi.ComponentResourceOptions,
): S3ObjectStore {
  return new S3ObjectStore(`${spec.stack}-objstore`, { ...options, spec }, opts);
}
