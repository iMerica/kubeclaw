/**
 * GCS object store (Phase 3.4): private bucket + dedicated service account + HMAC key.
 *
 * - Endpoint https://storage.googleapis.com, path-style (the XML API's native form).
 * - Credentials are an HMAC key for the dedicated SA; accessKey/secretKey are Pulumi secrets only.
 * - The SA gets roles/storage.objectAdmin on THIS bucket only (no project-level binding).
 * - SigV4 region string: spec.region. GCS acceptance of it is unverified; the live spike is deferred to 3.6.
 */
import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";
import type { ClusterSpec, ObjectStoreResult } from "../../types.js";

export const GCS_S3_ENDPOINT = "https://storage.googleapis.com";
export const DEFAULT_NONCURRENT_RETENTION_DAYS = 30;

export interface GcsObjectStoreArgs {
  spec: ClusterSpec;
  project?: string;
  /** Override the generated (project-scoped) bucket name. */
  bucketName?: string;
  /** Days to keep noncurrent object versions. Default 30. */
  noncurrentRetentionDays?: number;
  /** Opt-in: delete LIVE objects older than this many days (1 to 90). Unset by default (no live-object expiry). */
  retentionDays?: number;
  /** Allow `pulumi destroy` to delete a non-empty bucket. Default: true for size small, false for medium/large. */
  forceDestroy?: boolean;
}

export class GcsObjectStore extends pulumi.ComponentResource {
  public readonly bucket: gcp.storage.Bucket;
  public readonly serviceAccount: gcp.serviceaccount.Account;
  public readonly bucketAccess: gcp.storage.BucketIAMMember;
  public readonly hmacKey: gcp.storage.HmacKey;
  public readonly result: ObjectStoreResult;

  constructor(name: string, args: GcsObjectStoreArgs, opts?: pulumi.ComponentResourceOptions) {
    super("kubeclaw:gcp:GcsObjectStore", name, {}, opts);
    const { spec } = args;
    const project = args.project ?? gcp.config.project;
    if (!project)
      throw new Error("GCP project is required (gcp.project or the gcp:project config)");
    const noncurrentDays = args.noncurrentRetentionDays ?? DEFAULT_NONCURRENT_RETENTION_DAYS;
    const retentionDays = args.retentionDays;
    if (
      retentionDays !== undefined &&
      (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 90)
    )
      throw new Error(`retentionDays must be an integer in 1..90, got ${retentionDays}`);
    if (!Number.isInteger(noncurrentDays) || noncurrentDays < 1)
      throw new Error(`noncurrentRetentionDays must be a positive integer, got ${noncurrentDays}`);

    const bucketName = (args.bucketName ?? `${project}-${spec.stack}-snapshots`)
      .toLowerCase()
      .slice(0, 63);

    this.bucket = new gcp.storage.Bucket(
      `${name}-bucket`,
      {
        project: args.project,
        name: bucketName,
        location: spec.region,
        uniformBucketLevelAccess: true,
        publicAccessPrevention: "enforced",
        versioning: { enabled: true },
        forceDestroy: args.forceDestroy ?? spec.size === "small",
        labels: spec.tags,
        lifecycleRules: [
          {
            action: { type: "Delete" },
            condition: { daysSinceNoncurrentTime: noncurrentDays, withState: "ARCHIVED" },
          },
          ...(retentionDays === undefined
            ? []
            : [
                {
                  action: { type: "Delete" },
                  condition: { age: retentionDays, withState: "LIVE" },
                },
              ]),
          { action: { type: "AbortIncompleteMultipartUpload" }, condition: { age: 1 } },
        ],
      },
      { parent: this },
    );

    const accountId = `${spec.stack.slice(0, 20)}-objstore`.replace(/^-+/, "o");
    this.serviceAccount = new gcp.serviceaccount.Account(
      `${name}-sa`,
      {
        project: args.project,
        accountId,
        displayName: `KubeClaw object store (${spec.stack})`,
      },
      { parent: this },
    );

    // Bucket-scoped binding only.
    this.bucketAccess = new gcp.storage.BucketIAMMember(
      `${name}-objectadmin`,
      {
        bucket: this.bucket.name,
        role: "roles/storage.objectAdmin",
        member: pulumi.interpolate`serviceAccount:${this.serviceAccount.email}`,
      },
      { parent: this },
    );

    this.hmacKey = new gcp.storage.HmacKey(
      `${name}-hmac`,
      { project: args.project, serviceAccountEmail: this.serviceAccount.email },
      { parent: this },
    );

    const credentials = pulumi.secret(
      pulumi
        .all([this.hmacKey.accessId, this.hmacKey.secret])
        .apply(([accessKey, secretKey]): Record<string, string> => ({ accessKey, secretKey })),
    );

    this.result = {
      endpoint: pulumi.output(GCS_S3_ENDPOINT),
      bucket: this.bucket.name,
      region: pulumi.output(spec.region),
      pathStyle: true,
      credentials,
    };
    this.registerOutputs({ bucket: this.bucket.name });
  }
}
