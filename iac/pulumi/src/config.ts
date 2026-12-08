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
    aws: z
      .object({ accountId: z.string().regex(/^\d{12}$/, "aws.accountId must be 12 digits") })
      .strict()
      .optional(),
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
    if (c.cloud === "aws" && !c.aws) {
      ctx.addIssue({
        code: "custom",
        path: ["aws"],
        message: "aws.accountId is required when cloud=aws",
      });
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
