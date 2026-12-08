import type * as k8s from "@pulumi/kubernetes";
import type { ComponentResourceOptions, Output } from "@pulumi/pulumi";

/** `local` is a test-only pseudo-cloud (an existing kind cluster). It creates no cluster. */
export type CloudId = "gcp" | "aws" | "azure" | "local";
export type SizeName = "small" | "medium" | "large";
/** Contract name for SizeName (HANDOFF-CONTRACT section 2). */
export type SizeProfile = SizeName;
export type PoolRole = "system" | "workers";
export type CniName = "dataplane-v2" | "vpc-cni-strict" | "cilium" | "azure-cilium" | "kindnet";
export type AuthPlugin = "gke-gcloud-auth-plugin" | "aws-eks-get-token" | "kubelogin" | "none";

export interface NodeTaint {
  key: string;
  value: string;
  effect: "NoSchedule" | "NoExecute";
}

export interface NodePoolSpec {
  role: PoolRole;
  vcpu: number;
  memoryGiB: number;
  minNodes: number;
  maxNodes: number;
  bootDiskGiB: number;
  spot: boolean;
  labels: Record<string, string>;
  taints: NodeTaint[];
}

export interface ClusterSpec {
  stack: string;
  cloud: CloudId;
  region: string;
  zones: string[];
  k8sVersion: string;
  size: SizeName;
  pools: NodePoolSpec[];
  tags: Record<string, string>;
}

export interface ObjectStoreResult {
  endpoint: Output<string>;
  bucket: Output<string>;
  region: Output<string>;
  /** KubeClaw's client is path-style only. */
  pathStyle: boolean;
  /** Secret output: keys accessKey and secretKey. */
  credentials: Output<Record<string, string>>;
}

export interface ClusterResult {
  clusterName: Output<string>;
  /** Secret output. */
  kubeconfig: Output<string>;
  k8sProvider: k8s.Provider;
  cni: CniName;
  defaultStorageClass: string;
  objectStore: ObjectStoreResult;
}

export interface CloudProvider {
  id: CloudId;
  machineType(pool: NodePoolSpec): string;
  provision(spec: ClusterSpec, opts?: ComponentResourceOptions): ClusterResult;
}

/** Serialized handoff object. Source of truth: HANDOFF-CONTRACT.md section 2. */
export interface ClusterHandoff {
  apiVersion: "kubeclaw.ai/iac/v1alpha1";
  kind: "ClusterHandoff";
  cloud: CloudId;
  region: string;
  zones: string[];
  clusterName: string;
  stack: string;
  k8sVersion: string;
  cni: CniName;
  sizeProfile: SizeProfile;
  kubeconfig: { path: string; context: string; authPlugin: AuthPlugin };
  defaultStorageClass: { name: string; provisioner: string };
  objectStore: {
    endpoint: string;
    bucket: string;
    region: string;
    prefix: string;
    pathStyle: true;
    encryption: { mode: "SSE-S3" | "SSE-KMS"; kmsKeyId?: string };
    credentialsSecretRef: {
      namespace: string;
      name: string;
      accessKeyKey: string;
      secretKeyKey: string;
    };
    caBundleRef: { namespace: string; name: string; key: string; kind: "ConfigMap" };
    retentionDays: number;
  };
  nodePools: Array<{
    name: string;
    role: PoolRole | "workers-spot";
    machineType: string;
    min: number;
    max: number;
    labels: Record<string, string>;
    taints: string[];
  }>;
  namespaces: { iac: string };
  generatedAt: string;
}
