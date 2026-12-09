import type { ResourceValidationPolicy, StackValidationPolicy } from "@pulumi/policy";
import { T, asRecord, ofType } from "./util.js";

/**
 * Preflight rule 6 (OVERVIEW section 3): the object store is HTTPS and private. GCS and S3 endpoints
 * are HTTPS only. Policies cover privacy, uniform access and encryption.
 */
export const gcsBucketPrivate: ResourceValidationPolicy = {
  name: "bucket-private-gcs",
  description:
    "GCS buckets need uniform bucket-level access, enforced public access prevention, and no public IAM members.",
  enforcementLevel: "mandatory",
  validateResource: [
    ofType(T.gcsBucket, (b, args, report) => {
      if (b["uniformBucketLevelAccess"] !== true) {
        report(`GCS bucket "${args.name}" must set uniformBucketLevelAccess to true.`);
      }
      if (b["publicAccessPrevention"] !== "enforced") {
        report(`GCS bucket "${args.name}" must set publicAccessPrevention to "enforced".`);
      }
      const enc = asRecord(b["encryption"]);
      if (enc !== undefined && !enc["defaultKmsKeyName"]) {
        report(
          `GCS bucket "${args.name}" sets encryption without defaultKmsKeyName (omit it for Google-managed encryption).`,
        );
      }
    }),
    ofType(T.gcsBucketIamMember, (m, args, report) => {
      if (m["member"] === "allUsers" || m["member"] === "allAuthenticatedUsers") {
        report(`GCS IAM member "${args.name}" grants access to ${String(m["member"])}.`);
      }
    }),
    ofType(T.gcsBucketIamBinding, (m, args, report) => {
      const members = Array.isArray(m["members"]) ? (m["members"] as unknown[]) : [];
      if (members.some((x) => x === "allUsers" || x === "allAuthenticatedUsers")) {
        report(`GCS IAM binding "${args.name}" grants access to a public principal.`);
      }
    }),
  ],
};

/**
 * Azure variant. The S3 endpoint itself is the in-cluster S3Proxy (HTTPS, TLS cert from the IaC CA); this
 * policy covers the Blob storage account behind it: HTTPS only, TLS 1.2 minimum, no public blob access.
 */
export const azureBlobPrivate: ResourceValidationPolicy = {
  name: "bucket-private-azure",
  description:
    "Azure storage accounts need HTTPS-only traffic, TLS 1.2 or newer, and public blob access off; containers must be private.",
  enforcementLevel: "mandatory",
  validateResource: [
    ofType(T.azStorageAccount, (a, args, report) => {
      if (a["enableHttpsTrafficOnly"] !== true) {
        report(`Storage account "${args.name}" must set enableHttpsTrafficOnly to true.`);
      }
      if (a["minimumTlsVersion"] !== "TLS1_2" && a["minimumTlsVersion"] !== "TLS1_3") {
        report(`Storage account "${args.name}" must set minimumTlsVersion to TLS1_2 or TLS1_3.`);
      }
      if (a["allowBlobPublicAccess"] !== false) {
        report(`Storage account "${args.name}" must set allowBlobPublicAccess to false.`);
      }
    }),
    ofType(T.azBlobContainer, (c, args, report) => {
      if (c["publicAccess"] !== undefined && c["publicAccess"] !== "None") {
        report(`Blob container "${args.name}" must have publicAccess "None".`);
      }
    }),
  ],
};

export const s3BucketPrivate: StackValidationPolicy = {
  name: "bucket-private-s3",
  description:
    "S3 buckets need a full public access block, default encryption, and a TLS-only bucket policy.",
  enforcementLevel: "mandatory",
  validateStack: (args, report) => {
    const buckets = args.resources.filter((r) => r.type === T.s3Bucket || r.type === T.s3BucketV2);
    if (buckets.length === 0) return;
    const pab = args.resources.filter((r) => r.type === T.s3PublicAccessBlock);
    const fullPab = pab.some((r) =>
      ["blockPublicAcls", "blockPublicPolicy", "ignorePublicAcls", "restrictPublicBuckets"].every(
        (k) => (r.props as Record<string, unknown>)[k] === true,
      ),
    );
    if (!fullPab) {
      report(
        "S3 buckets need an aws.s3.BucketPublicAccessBlock with all four block/ignore/restrict flags true.",
      );
    }
    if (!args.resources.some((r) => r.type === T.s3Sse)) {
      report(
        "S3 buckets need default encryption (aws.s3.BucketServerSideEncryptionConfigurationV2).",
      );
    }
    const tlsOnly = args.resources.some((r) => {
      if (r.type !== T.s3Policy) return false;
      const doc = (r.props as Record<string, unknown>)["policy"];
      const text = typeof doc === "string" ? doc : JSON.stringify(doc ?? "");
      return text.includes("aws:SecureTransport") && /false/i.test(text) && /Deny/.test(text);
    });
    if (!tlsOnly) {
      report(
        "S3 buckets need a bucket policy that denies requests where aws:SecureTransport is false.",
      );
    }
    for (const b of buckets) {
      // `acl` is computed by the provider, so reading it throws during preview ("can't be known").
      // An unknown ACL cannot be a literal public one; BucketOwnershipControls also disables ACLs.
      // The advisory policy bucket-acl-unknown records that this check was skipped.
      let acl: unknown;
      try {
        acl = (b.props as Record<string, unknown>)["acl"];
      } catch {
        continue;
      }
      if (acl === "public-read" || acl === "public-read-write") {
        report(`S3 bucket "${b.name}" uses a public ACL.`);
      }
    }
  },
};

/** Advisory companion to bucket-private-s3: notes buckets whose ACL is unknown at preview. */
export const s3BucketAclUnknown: StackValidationPolicy = {
  name: "bucket-acl-unknown",
  description:
    "Notes S3 buckets whose ACL is unknown at preview, so the public-ACL check could not run on them.",
  enforcementLevel: "advisory",
  validateStack: (args, report) => {
    for (const b of args.resources) {
      if (b.type !== T.s3Bucket && b.type !== T.s3BucketV2) continue;
      try {
        void (b.props as Record<string, unknown>)["acl"];
      } catch {
        report(
          `S3 bucket "${b.name}" has an ACL unknown at preview; the public-ACL check runs only at apply. ` +
            "BucketOwnershipControls and the public access block still apply.",
        );
      }
    }
  },
};
