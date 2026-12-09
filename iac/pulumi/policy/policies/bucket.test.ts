import { describe, expect, it } from "vitest";
import {
  azureBlobPrivate,
  gcsBucketPrivate,
  s3BucketAclUnknown,
  s3BucketPrivate,
} from "./bucket-https-private.js";
import { runResourcePolicy, runStackPolicy } from "../testing.js";

const GCS = "gcp:storage/bucket:Bucket";
const goodGcs = { uniformBucketLevelAccess: true, publicAccessPrevention: "enforced" };

describe("bucket-private-gcs", () => {
  const run = (rs: Parameters<typeof runResourcePolicy>[1]) =>
    runResourcePolicy(gcsBucketPrivate, rs);
  it("passes a private uniform bucket", () => {
    expect(run([{ type: GCS, props: goodGcs }])).toEqual([]);
  });
  it("rejects non-uniform or non-enforced buckets", () => {
    expect(
      run([{ type: GCS, props: { ...goodGcs, uniformBucketLevelAccess: false } }]),
    ).toHaveLength(1);
    expect(
      run([{ type: GCS, props: { ...goodGcs, publicAccessPrevention: "inherited" } }]),
    ).toHaveLength(1);
    expect(run([{ type: GCS, props: {} }])).toHaveLength(2);
  });
  it("rejects public IAM and half-set encryption", () => {
    expect(
      run([{ type: "gcp:storage/bucketIAMMember:BucketIAMMember", props: { member: "allUsers" } }]),
    ).toHaveLength(1);
    expect(
      run([
        {
          type: "gcp:storage/bucketIAMBinding:BucketIAMBinding",
          props: { members: ["allAuthenticatedUsers"] },
        },
      ]),
    ).toHaveLength(1);
    expect(run([{ type: GCS, props: { ...goodGcs, encryption: {} } }])).toHaveLength(1);
  });
});

describe("bucket-private-s3", () => {
  const bucket = { type: "aws:s3/bucketV2:BucketV2", props: {} };
  const pab = {
    type: "aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock",
    props: {
      blockPublicAcls: true,
      blockPublicPolicy: true,
      ignorePublicAcls: true,
      restrictPublicBuckets: true,
    },
  };
  const sse = {
    type: "aws:s3/bucketServerSideEncryptionConfigurationV2:BucketServerSideEncryptionConfigurationV2",
    props: {},
  };
  const tls = {
    type: "aws:s3/bucketPolicy:BucketPolicy",
    props: {
      policy: JSON.stringify({
        Statement: [{ Effect: "Deny", Condition: { Bool: { "aws:SecureTransport": "false" } } }],
      }),
    },
  };
  const run = (rs: Parameters<typeof runStackPolicy>[1]) => runStackPolicy(s3BucketPrivate, rs);
  it("passes a fully locked bucket and a stack without buckets", () => {
    expect(run([bucket, pab, sse, tls])).toEqual([]);
    expect(run([])).toEqual([]);
  });
  it("tolerates an ACL that is unknown during preview but still flags a public one", () => {
    const unknownAcl = {
      ...bucket,
      props: new Proxy(
        {},
        {
          get(_t, k) {
            if (k === "acl") throw new Error("string value at .acl can't be known during preview");
            return undefined;
          },
        },
      ) as Record<string, unknown>,
    };
    expect(run([unknownAcl, pab, sse, tls])).toEqual([]);
    expect(run([{ ...bucket, props: { acl: "public-read" } }, pab, sse, tls])).toHaveLength(1);
  });
  it("rejects each missing control", () => {
    expect(run([bucket, sse, tls])).toHaveLength(1);
    expect(run([bucket, pab, tls])).toHaveLength(1);
    expect(run([bucket, pab, sse])).toHaveLength(1);
    expect(
      run([bucket, { ...pab, props: { ...pab.props, restrictPublicBuckets: false } }, sse, tls]),
    ).toHaveLength(1);
  });
});

describe("bucket-acl-unknown (advisory)", () => {
  const unknownAcl = () => ({
    type: "aws:s3/bucketV2:BucketV2",
    name: "snap",
    props: new Proxy(
      {},
      {
        get(_t, k) {
          if (k === "acl") throw new Error("string value at .acl can't be known during preview");
          return undefined;
        },
      },
    ) as Record<string, unknown>,
  });
  it("is advisory so it cannot fail a preview", () => {
    expect(s3BucketAclUnknown.enforcementLevel).toBe("advisory");
  });
  it("notes a bucket whose ACL is unknown at preview", () => {
    const out = runStackPolicy(s3BucketAclUnknown, [unknownAcl()]);
    expect(out).toHaveLength(1);
    expect(out[0]).toContain("snap");
    expect(out[0]).toContain("unknown at preview");
  });
  it("is silent for a known ACL and for non-bucket resources", () => {
    expect(
      runStackPolicy(s3BucketAclUnknown, [
        { type: "aws:s3/bucketV2:BucketV2", props: { acl: "private" } },
        { type: "aws:iam/role:Role", props: {} },
      ]),
    ).toEqual([]);
  });
});

describe("bucket-private-azure", () => {
  const ACCOUNT = "azure-native:storage:StorageAccount";
  const CONTAINER = "azure-native:storage:BlobContainer";
  const good = {
    enableHttpsTrafficOnly: true,
    minimumTlsVersion: "TLS1_2",
    allowBlobPublicAccess: false,
  };
  const run = (rs: Parameters<typeof runResourcePolicy>[1]) =>
    runResourcePolicy(azureBlobPrivate, rs);
  it("passes a hardened account and a private container", () => {
    expect(
      run([
        { type: ACCOUNT, props: good },
        { type: CONTAINER, props: { publicAccess: "None" } },
        { type: CONTAINER, props: {} },
      ]),
    ).toEqual([]);
  });
  it("rejects weak accounts", () => {
    expect(
      run([{ type: ACCOUNT, props: { ...good, enableHttpsTrafficOnly: false } }]),
    ).toHaveLength(1);
    expect(run([{ type: ACCOUNT, props: { ...good, minimumTlsVersion: "TLS1_0" } }])).toHaveLength(
      1,
    );
    expect(run([{ type: ACCOUNT, props: { ...good, allowBlobPublicAccess: true } }])).toHaveLength(
      1,
    );
    expect(run([{ type: ACCOUNT, props: {} }])).toHaveLength(3);
  });
  it("rejects public containers", () => {
    expect(run([{ type: CONTAINER, props: { publicAccess: "Blob" } }])).toHaveLength(1);
    expect(run([{ type: CONTAINER, props: { publicAccess: "Container" } }])).toHaveLength(1);
  });
});
