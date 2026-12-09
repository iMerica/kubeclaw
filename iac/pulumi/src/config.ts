import { z } from "zod";
import type { CloudId, PoolRole, SizeName } from "./types.js";

export const MIN_K8S_MINOR = 34;

const poolOverride = z
  .object({
    minNodes: z.number().int().min(0).optional(),
    maxNodes: z.number().int().min(1).optional(),
    bootDiskGiB: z.number().int().min(50).optional(),
  })
  .strict();

const k8sVersion = z
  .string()
  .regex(/^1\.\d+(\.\d+)?$/, 'k8sVersion must look like "1.37" or "1.37.1"')
  .refine((v) => Number(v.split(".")[1]) >= MIN_K8S_MINOR, {
    message: `k8sVersion must be >= 1.${MIN_K8S_MINOR} (KubeClaw preflight needs PodCertificateRequest and ClusterTrustBundle)`,
  });

/** Test-only: points the `local` pseudo-provider at an existing kind cluster. */
export const localSchema = z
  .object({
    kubeconfig: z.string().min(1, "local.kubeconfig is required"),
    context: z.string().min(1, "local.context is required"),
    clusterName: z.string().min(1).default("kind"),
    storageClass: z.string().min(1).default("kubeclaw-local"),
    storageProvisioner: z.string().min(1).default("rancher.io/local-path"),
    /** Existing default classes to demote (kind ships `standard`). */
    demoteDefaults: z.array(z.string()).default(["standard"]),
    s3Endpoint: z.string().default("https://s3.local.invalid:9000"),
    bucket: z.string().default("kubeclaw-local"),
    region: z.string().default("us-east-1"),
    caBundlePem: z.string().default("# local kind: no TLS object store, placeholder"),
  })
  .strict();
export type LocalConfig = z.infer<typeof localSchema>;

const cidr = z
  .string()
  .regex(/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/, 'must be a CIDR like "10.0.0.0/20"');

/** GCP settings. Network and control-plane knobs are optional; see providers/gcp/network.ts. */
export const gcpSchema = z
  .object({
    project: z.string().min(1, "gcp.project is required"),
    nodeCidr: cidr.optional(),
    podCidr: cidr.optional(),
    serviceCidr: cidr.optional(),
    maxPodsPerNode: z.number().int().min(8).max(256).optional(),
    controlPlane: z
      .object({
        /** "public-authorized" (default) needs authorizedNetworks. "private" needs a VPC-reachable operator. */
        mode: z.enum(["public-authorized", "private"]).default("public-authorized"),
        authorizedNetworks: z
          .array(z.object({ name: z.string().min(1), cidr }).strict())
          .default([]),
        masterCidr: cidr.optional(),
      })
      .strict()
      .optional(),
    /** Default: on for medium and large, off for small. */
    deletionProtection: z.boolean().optional(),
    /** PEM roots for storage.googleapis.com (the KubeClaw client has no system roots). */
    caBundlePem: z.string().optional(),
  })
  .strict();
export type GcpConfig = z.infer<typeof gcpSchema>;

/** AWS settings. Availability zones come from the top-level `zones` (explicit, no lookup; see providers/aws/index.ts). */
export const awsSchema = z
  .object({
    accountId: z.string().regex(/^\d{12}$/, "aws.accountId must be 12 digits"),
    /** IAM user/role ARN that becomes cluster-admin via an EKS access entry (the creator is not auto-admin). */
    adminPrincipalArn: z
      .string()
      .regex(
        /^arn:aws[a-z-]*:iam::\d{12}:(user|role)\/.+$/,
        "aws.adminPrincipalArn must be an IAM user or role ARN",
      ),
    vpcCidr: cidr.optional(),
    /** Public API endpoint on/off. Default on (IAM-authenticated). */
    endpointPublicAccess: z.boolean().optional(),
    endpointPrivateAccess: z.boolean().optional(),
    /** CIDRs allowed on the public endpoint. Required (non-empty) while the public endpoint is on; 0.0.0.0/0 is rejected. */
    endpointAccessCidrs: z.array(cidr).optional(),
    logTypes: z
      .array(z.enum(["api", "audit", "authenticator", "controllerManager", "scheduler"]))
      .optional(),
    /** Overrides for the pinned managed add-on versions. */
    addonVersions: z
      .record(
        z.enum([
          "vpc-cni",
          "coredns",
          "kube-proxy",
          "aws-ebs-csi-driver",
          "eks-pod-identity-agent",
        ]),
        z.string().min(1),
      )
      .optional(),
    deletionProtection: z.boolean().optional(),
    amiFamily: z.enum(["al2023", "bottlerocket"]).optional(),
    /** S3 bucket name. Default kubeclaw-<stack>-snapshots-<accountId> (names are global). */
    bucketName: z.string().min(3).max(63).optional(),
    kmsKeyArn: z.string().optional(),
    /** PEM roots for s3.<region>.amazonaws.com (the KubeClaw client has no system roots). */
    caBundlePem: z.string().optional(),
  })
  .strict();
export type AwsConfig = z.infer<typeof awsSchema>;

const guid = z
  .string()
  .regex(
    /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/,
    "must be a GUID",
  );

/**
 * Azure settings. The Azure region is the top-level `region` (for example "eastus2"; no default, since SKU
 * availability and vCPU quota are per region). Availability zones come from the top-level `zones` as
 * "1", "2", "3" (explicit, no lookup; see providers/azure/index.ts).
 */
export const azureSchema = z
  .object({
    subscriptionId: guid,
    /** Resource group name. Default kubeclaw-<stack>. The IaC creates it. */
    resourceGroupName: z.string().min(1).max(90).optional(),
    vnetCidr: cidr.optional(),
    /** Overlay pod CIDR (not routed in the VNet). Must not overlap vnetCidr or serviceCidr. */
    podCidr: cidr.optional(),
    /** Kubernetes service CIDR. Must not overlap vnetCidr or podCidr. */
    serviceCidr: cidr.optional(),
    /**
     * Public API server access list. Required (non-empty) unless privateCluster is true; 0.0.0.0/0 is rejected.
     * The NAT gateway egress IP is added automatically so nodes can reach the API server.
     */
    authorizedIpRanges: z.array(cidr).default([]),
    /** Private API server (private link). Needs an operator that can resolve and reach the VNet. Default false. */
    privateCluster: z.boolean().default(false),
    /** Entra ID group object IDs that get cluster-admin. Required while local accounts are disabled. */
    adminGroupObjectIds: z.array(guid).default([]),
    /** Default true: Entra ID only (no static admin kubeconfig). */
    disableLocalAccounts: z.boolean().default(true),
    /** Default Free for small, Standard for medium and large. */
    skuTier: z.enum(["Free", "Standard"]).optional(),
    /** Default: a CanNotDelete lock on the resource group for medium and large. */
    deletionProtection: z.boolean().optional(),
    /** Object store (S3Proxy over Azure Blob, ADR-IAC-007). All optional. */
    objectStore: z
      .object({
        /** workload-identity (default, shared-key access off) or account-key (fallback). */
        authMode: z.enum(["workload-identity", "account-key"]).optional(),
        /** Storage account name override (global, 3 to 24 lowercase alphanumerics). */
        accountName: z
          .string()
          .regex(/^[a-z0-9]{3,24}$/, "must be 3 to 24 lowercase letters and digits")
          .optional(),
        bucketName: z.string().min(3).max(63).optional(),
        noncurrentRetentionDays: z.number().int().min(1).optional(),
        /** Opt-in live-object expiry (1 to 90 days). Unset by default. */
        retentionDays: z.number().int().min(1).max(90).optional(),
        forceDestroy: z.boolean().optional(),
        replicas: z.number().int().min(1).max(5).optional(),
      })
      .strict()
      .optional(),
  })
  .strict();
export type AzureConfig = z.infer<typeof azureSchema>;

export const stackConfigSchema = z
  .object({
    cloud: z.enum(["gcp", "aws", "azure", "local"], {
      error: (i) => `cloud must be one of gcp, aws, azure (got ${JSON.stringify(i.input)})`,
    }),
    size: z.enum(["small", "medium", "large"], {
      error: (i) => `size must be one of small, medium, large (got ${JSON.stringify(i.input)})`,
    }),
    region: z.string().min(1, "region is required"),
    zones: z.array(z.string().min(1)).optional(),
    k8sVersion: k8sVersion.default("1.37"),
    poolOverrides: z
      .object({ system: poolOverride.optional(), workers: poolOverride.optional() })
      .strict()
      .optional(),
    workerSpot: z.boolean().default(false),
    tags: z.record(z.string(), z.string()).default({}),
    gcp: gcpSchema.optional(),
    local: localSchema.optional(),
    aws: awsSchema.optional(),
    azure: azureSchema.optional(),
  })
  .strict()
  .superRefine((c, ctx) => {
    if (c.cloud === "gcp" && !c.gcp) {
      ctx.addIssue({
        code: "custom",
        path: ["gcp"],
        message: "gcp.project is required when cloud=gcp",
      });
    }
    if (c.cloud === "gcp" && c.gcp) {
      const cp = c.gcp.controlPlane;
      const mode = cp?.mode ?? "public-authorized";
      if (mode === "public-authorized" && !(cp?.authorizedNetworks.length ?? 0)) {
        ctx.addIssue({
          code: "custom",
          path: ["gcp", "controlPlane", "authorizedNetworks"],
          message:
            "gcp.controlPlane.authorizedNetworks needs at least one CIDR (e.g. your office or CI egress /32), " +
            'or set gcp.controlPlane.mode to "private". 0.0.0.0/0 is rejected.',
        });
      }
      if (cp?.authorizedNetworks.some((n) => n.cidr === "0.0.0.0/0")) {
        ctx.addIssue({
          code: "custom",
          path: ["gcp", "controlPlane", "authorizedNetworks"],
          message: "authorizedNetworks must not contain 0.0.0.0/0",
        });
      }
    }
    if (c.cloud === "aws" && c.aws) {
      const a = c.aws;
      const cidrs = a.endpointAccessCidrs ?? [];
      if ((a.endpointPublicAccess ?? true) && cidrs.length === 0) {
        ctx.addIssue({
          code: "custom",
          path: ["aws", "endpointAccessCidrs"],
          message:
            "aws.endpointAccessCidrs needs at least one CIDR (e.g. your office or CI egress /32), " +
            "or set aws.endpointPublicAccess to false (private-only endpoint). 0.0.0.0/0 is rejected.",
        });
      }
      if (cidrs.includes("0.0.0.0/0")) {
        ctx.addIssue({
          code: "custom",
          path: ["aws", "endpointAccessCidrs"],
          message: "aws.endpointAccessCidrs must not contain 0.0.0.0/0",
        });
      }
    }
    if (c.cloud === "aws" && !c.aws) {
      ctx.addIssue({
        code: "custom",
        path: ["aws"],
        message: "aws.accountId and aws.adminPrincipalArn are required when cloud=aws",
      });
    }
    if (c.cloud === "aws") {
      const want = c.size === "small" ? 1 : 3;
      if ((c.zones?.length ?? 0) !== want) {
        ctx.addIssue({
          code: "custom",
          path: ["zones"],
          message: `zones must list exactly ${want} availability zone(s) for aws size ${c.size} (e.g. ${c.region}a)`,
        });
      }
    }
    if (c.cloud === "azure" && !c.azure) {
      ctx.addIssue({
        code: "custom",
        path: ["azure"],
        message: "azure.subscriptionId is required when cloud=azure",
      });
    }
    if (c.cloud === "azure" && c.azure) {
      const a = c.azure;
      if (!a.privateCluster && a.authorizedIpRanges.length === 0) {
        ctx.addIssue({
          code: "custom",
          path: ["azure", "authorizedIpRanges"],
          message:
            "azure.authorizedIpRanges needs at least one CIDR (e.g. your office or CI egress /32), " +
            "or set azure.privateCluster to true. 0.0.0.0/0 is rejected.",
        });
      }
      if (a.authorizedIpRanges.includes("0.0.0.0/0")) {
        ctx.addIssue({
          code: "custom",
          path: ["azure", "authorizedIpRanges"],
          message: "azure.authorizedIpRanges must not contain 0.0.0.0/0",
        });
      }
      if (a.disableLocalAccounts && a.adminGroupObjectIds.length === 0) {
        ctx.addIssue({
          code: "custom",
          path: ["azure", "adminGroupObjectIds"],
          message:
            "azure.adminGroupObjectIds needs at least one Entra ID group while local accounts are disabled, " +
            "or set azure.disableLocalAccounts to false.",
        });
      }
      const want = c.size === "small" ? 1 : 3;
      if ((c.zones?.length ?? 0) !== want) {
        ctx.addIssue({
          code: "custom",
          path: ["zones"],
          message: `zones must list exactly ${want} availability zone(s) for azure size ${c.size} (for example "1")`,
        });
      }
      if ((c.zones ?? []).some((z) => !/^[1-3]$/.test(z))) {
        ctx.addIssue({
          code: "custom",
          path: ["zones"],
          message: 'azure zones must be "1", "2" or "3"',
        });
      }
    }
    if (c.cloud === "local" && !c.local) {
      ctx.addIssue({
        code: "custom",
        path: ["local"],
        message: "local.kubeconfig and local.context are required when cloud=local",
      });
    }
    if (c.workerSpot && c.size !== "large") {
      ctx.addIssue({
        code: "custom",
        path: ["workerSpot"],
        message: "workerSpot is only offered for size=large",
      });
    }
  });

export type StackConfig = z.infer<typeof stackConfigSchema>;
export type PoolOverrides = Partial<Record<PoolRole, z.infer<typeof poolOverride>>>;
export type { CloudId, SizeName };

/** Validate raw stack config. Throws one Error listing every problem. */
export function parseStackConfig(raw: unknown): StackConfig {
  const r = stackConfigSchema.safeParse(raw);
  if (r.success) return r.data;
  const lines = r.error.issues.map(
    (i) => `  - ${i.path.length ? i.path.join(".") : "(root)"}: ${i.message}`,
  );
  throw new Error(`Invalid kubeclaw stack config:\n${lines.join("\n")}`);
}
