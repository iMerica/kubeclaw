import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";
import { runStackPolicy } from "../policy/testing.js";
import { s3BucketPrivate } from "../policy/policies/bucket-https-private.js";
import { buildClusterSpec } from "../src/spec.js";
import type { StackConfig } from "../src/config.js";

const T = {
  bucket: "aws:s3/bucketV2:BucketV2",
  pab: "aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock",
  own: "aws:s3/bucketOwnershipControls:BucketOwnershipControls",
  sse: "aws:s3/bucketServerSideEncryptionConfigurationV2:BucketServerSideEncryptionConfigurationV2",
  ver: "aws:s3/bucketVersioningV2:BucketVersioningV2",
  lc: "aws:s3/bucketLifecycleConfigurationV2:BucketLifecycleConfigurationV2",
  pol: "aws:s3/bucketPolicy:BucketPolicy",
  user: "aws:iam/user:User",
  userPolicy: "aws:iam/userPolicy:UserPolicy",
  key: "aws:iam/accessKey:AccessKey",
};
const resources: RecordedResource[] = [];
let mod: typeof import("../src/providers/aws/objectstore.js");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Inputs = Record<string, any>;

beforeAll(async () => {
  await pulumi.runtime.setMocks(
    {
      newResource(args) {
        resources.push({ type: args.type, name: args.name, inputs: args.inputs });
        const state: Record<string, unknown> = { ...args.inputs };
        if (args.type === T.bucket) state["arn"] = `arn:aws:s3:::${String(args.inputs["bucket"])}`;
        if (args.type === T.key) {
          state["secret"] = "aws-secret-value";
        }
        return { id: args.type === T.key ? "AKIAEXAMPLE" : `${args.name}-id`, state };
      },
      call: (args) => args.inputs,
    },
    "kubeclaw-cluster",
    "test",
    false,
  );
  mod = await import("../src/providers/aws/objectstore.js");
});

const cfg = {
  cloud: "aws",
  size: "small",
  region: "us-east-1",
  k8sVersion: "1.37",
  workerSpot: false,
  tags: {},
} as StackConfig;

async function build(stack: string, options = {}, size: StackConfig["size"] = "small") {
  const spec = buildClusterSpec(stack, { ...cfg, size } as StackConfig);
  const s = mod.provisionS3ObjectStore(spec, options);
  await val(s.accessKey.id);
  await val(s.bucketPolicy.id);
  await val(s.userPolicy.id);
  await val(s.lifecycle.id);
  return s;
}

const isSecret = (o: pulumi.Output<unknown>) =>
  (o as unknown as { isSecret: Promise<boolean> }).isSecret;
const val = <T>(o: pulumi.Output<T>) => new Promise<T>((r) => o.apply(r));
const inputs = (type: string, stack: string): Inputs =>
  findResources(resources, type).find((r) => r.name.startsWith(`${stack}-objstore-`))!
    .inputs as Inputs;
const parse = (v: unknown) => JSON.parse(v as string) as Inputs;

describe("S3 object store", () => {
  it("bucket is private, owner-enforced, encrypted and versioned", async () => {
    await build("s3-a");
    const pab = inputs(T.pab, "s3-a");
    for (const k of [
      "blockPublicAcls",
      "blockPublicPolicy",
      "ignorePublicAcls",
      "restrictPublicBuckets",
    ])
      expect(pab[k]).toBe(true);
    expect(inputs(T.own, "s3-a")["rule"]).toEqual({ objectOwnership: "BucketOwnerEnforced" });
    expect(inputs(T.sse, "s3-a")["rules"][0].applyServerSideEncryptionByDefault).toEqual({
      sseAlgorithm: "AES256",
    });
    expect(inputs(T.ver, "s3-a")["versioningConfiguration"]).toEqual({ status: "Enabled" });
    expect(inputs(T.bucket, "s3-a")["bucket"]).toBe("kubeclaw-s3-a-snapshots");
  });

  it("KMS is optional and grants the user only that key", async () => {
    await build("s3-k", { kmsKeyArn: "arn:aws:kms:us-east-1:1:key/abc" });
    const d = inputs(T.sse, "s3-k")["rules"][0].applyServerSideEncryptionByDefault;
    expect(d).toEqual({
      sseAlgorithm: "aws:kms",
      kmsMasterKeyId: "arn:aws:kms:us-east-1:1:key/abc",
    });
    const kms = parse(inputs(T.userPolicy, "s3-k")["policy"]).Statement.find(
      (s: Inputs) => s["Sid"] === "KmsUse",
    );
    expect(kms.Resource).toEqual(["arn:aws:kms:us-east-1:1:key/abc"]);
  });

  it("lifecycle defaults: 30d noncurrent, 1d abort-multipart, no live expiry", async () => {
    await build("s3-l");
    const rules = inputs(T.lc, "s3-l")["rules"] as Inputs[];
    expect(
      rules.find((r) => r["id"] === "noncurrent-versions")?.["noncurrentVersionExpiration"],
    ).toEqual({
      noncurrentDays: 30,
    });
    expect(
      rules.find((r) => r["id"] === "abort-incomplete-multipart")?.[
        "abortIncompleteMultipartUpload"
      ],
    ).toEqual({ daysAfterInitiation: 1 });
    expect(rules.some((r) => r["expiration"] !== undefined)).toBe(false);
  });

  it("lifecycle is configurable and validated", async () => {
    await build("s3-m", { noncurrentRetentionDays: 10, retentionDays: 14 });
    const rules = inputs(T.lc, "s3-m")["rules"] as Inputs[];
    expect(rules[0]!["noncurrentVersionExpiration"]).toEqual({ noncurrentDays: 10 });
    expect(rules.find((r) => r["id"] === "live-object-expiry")?.["expiration"]).toEqual({
      days: 14,
    });
    await expect(build("s3-n", { retentionDays: 91 })).rejects.toThrow(/1\.\.90/);
  });

  it("forceDestroy defaults false for medium/large, true for small, overridable", async () => {
    for (const [size, stack, want] of [
      ["small", "s3-fs", true],
      ["medium", "s3-fm", false],
      ["large", "s3-fl", false],
    ] as const) {
      await build(stack, {}, size);
      expect(inputs(T.bucket, stack)["forceDestroy"]).toBe(want);
    }
    await build("s3-fo", { forceDestroy: true }, "medium");
    expect(inputs(T.bucket, "s3-fo")["forceDestroy"]).toBe(true);
  });

  it("bucket policy denies non-TLS requests and the bucket-https-private policy passes", async () => {
    await build("s3-p");
    const doc = parse(inputs(T.pol, "s3-p")["policy"]);
    const st = doc.Statement[0];
    expect(st.Effect).toBe("Deny");
    expect(st.Condition).toEqual({ Bool: { "aws:SecureTransport": "false" } });
    const mine = resources
      .filter((r) => r.name.startsWith("s3-p-objstore-"))
      .map((r) => ({ type: r.type, name: r.name, props: r.inputs as Inputs }));
    expect(runStackPolicy(s3BucketPrivate, mine)).toEqual([]);
  });

  it("default bucket name carries the account id suffix, truncated to 63 chars", async () => {
    await build("s3-n", { accountId: "123456789012" });
    expect(inputs(T.bucket, "s3-n")["bucket"]).toBe("kubeclaw-s3-n-snapshots-123456789012");
    const long = mod.defaultBucketName("x".repeat(80), "123456789012");
    expect(long).toHaveLength(63);
    expect(long.endsWith("-123456789012")).toBe(true);
  });

  it("IAM is scoped to the handoff prefix", async () => {
    await build("s3-i");
    const doc = parse(inputs(T.userPolicy, "s3-i")["policy"]);
    const arn = "arn:aws:s3:::kubeclaw-s3-i-snapshots";
    const resourcesAll = doc.Statement.flatMap((s: Inputs) => s["Resource"] as string[]);
    expect(resourcesAll.sort()).toEqual([arn, arn, `${arn}/kubeclaw/snapshots/*`].sort());
    const list = doc.Statement.find((s: Inputs) => s["Sid"] === "BucketList");
    expect(list["Condition"]).toEqual({ StringLike: { "s3:prefix": ["kubeclaw/snapshots/*"] } });
    expect(list["Action"]).not.toContain("s3:GetBucketLocation");
    const actions = doc.Statement.flatMap((s: Inputs) => s["Action"] as string[]);
    expect(actions.every((a: string) => a.startsWith("s3:") && !a.includes("*"))).toBe(true);
    expect(doc.Statement.every((s: Inputs) => s["Effect"] === "Allow")).toBe(true);
    expect(findResources(resources, T.user).some((r) => r.name.startsWith("s3-i-objstore-"))).toBe(
      true,
    );
  });

  it("rejects a prefix that is not a clean folder", async () => {
    expect(() =>
      mod.provisionS3ObjectStore(buildClusterSpec("s3-bad", cfg), { prefix: "/x" }),
    ).toThrow(/prefix/);
  });

  it("endpoint, path-style and region", async () => {
    const r = (await build("s3-e")).result;
    expect(await val(r.endpoint)).toBe("https://s3.us-east-1.amazonaws.com");
    expect(r.pathStyle).toBe(true);
    expect(await val(r.region)).toBe("us-east-1");
    expect(await val(r.bucket)).toBe("kubeclaw-s3-e-snapshots");
  });

  it("credentials are secret outputs", async () => {
    const r = (await build("s3-s")).result;
    expect(await isSecret(r.credentials)).toBe(true);
    expect(await val(r.credentials)).toEqual({
      accessKey: "AKIAEXAMPLE",
      secretKey: "aws-secret-value",
    });
    expect(await isSecret(r.endpoint)).toBe(false);
    expect(await isSecret(r.bucket)).toBe(false);
  });
});
