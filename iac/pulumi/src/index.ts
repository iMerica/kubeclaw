// Entrypoint: config -> spec -> provider -> cluster -> baseline -> handoff outputs.
import * as pulumi from "@pulumi/pulumi";
import { parseStackConfig } from "./config.js";
import { applyBaseline } from "./baseline/index.js";
import { getProvider } from "./providers/registry.js";
import { KubeclawCluster } from "./components.js";
import {
  EKS_DEMOTE_DEFAULTS,
  EKS_STORAGE_PARAMETERS,
  EKS_STORAGE_PROVISIONER,
  S3_CA_DEFAULT,
} from "./providers/aws/index.js";
import { eksContextName } from "./providers/aws/kubeconfig.js";
import { aksContextName } from "./providers/azure/kubeconfig.js";
import { AKS_STORAGE_PROVISIONER, type AzureCloudProvider } from "./providers/azure/index.js";
import { clusterLocation } from "./providers/gcp/cluster.js";
import {
  GCS_CA_DEFAULT,
  GKE_DEMOTE_DEFAULTS,
  GKE_STORAGE_PROVISIONER,
} from "./providers/gcp/index.js";
import { gkeContextName } from "./providers/gcp/kubeconfig.js";
import type { ClusterHandoff } from "./types.js";
import { buildClusterSpec } from "./spec.js";

const cfg = parseStackConfig(new pulumi.Config("kubeclaw").requireObject("cluster"));
const spec = buildClusterSpec(pulumi.getStack(), cfg);
const root = new KubeclawCluster(spec.stack);
const provider = getProvider(spec.cloud, cfg.local, cfg.gcp, cfg.aws, cfg.azure);
const cluster = provider.provision(spec, { parent: root });

// The shared baseline is wired for gcp (Wave 3), aws (Wave 4), azure (Wave 6) and the local pseudo-provider.
function baselineFor(): pulumi.Output<ClusterHandoff> | undefined {
  if (cfg.cloud === "local" && cfg.local) {
    return applyBaseline({
      spec,
      cluster,
      provider,
      kubeContext: cfg.local.context,
      authPlugin: "none",
      storage: {
        provisioner: cfg.local.storageProvisioner,
        demoteDefaults: cfg.local.demoteDefaults,
      },
      caBundlePem: cfg.local.caBundlePem,
    }).handoff;
  }
  if (cfg.cloud === "gcp" && cfg.gcp) {
    const { location } = clusterLocation(spec);
    return applyBaseline({
      spec,
      cluster,
      provider,
      kubeContext: gkeContextName(cfg.gcp.project, location, spec.stack),
      authPlugin: "gke-gcloud-auth-plugin",
      storage: {
        provisioner: GKE_STORAGE_PROVISIONER,
        parameters: { type: "pd-balanced" },
        demoteDefaults: GKE_DEMOTE_DEFAULTS,
      },
      caBundlePem: cfg.gcp.caBundlePem ?? GCS_CA_DEFAULT,
    }).handoff;
  }
  if (cfg.cloud === "aws" && cfg.aws) {
    return applyBaseline({
      spec,
      cluster,
      provider,
      kubeContext: eksContextName(spec.region, cfg.aws.accountId, spec.stack),
      authPlugin: "aws-eks-get-token",
      storage: {
        provisioner: EKS_STORAGE_PROVISIONER,
        parameters: EKS_STORAGE_PARAMETERS,
        demoteDefaults: EKS_DEMOTE_DEFAULTS,
      },
      caBundlePem: cfg.aws.caBundlePem ?? S3_CA_DEFAULT,
    }).handoff;
  }
  if (cfg.cloud === "azure" && cfg.azure) {
    const gateway = (provider as AzureCloudProvider).s3proxy();
    if (!gateway) throw new Error("azure: the S3Proxy gateway was not created by provision()");
    return applyBaseline({
      spec,
      cluster,
      provider,
      kubeContext: aksContextName(spec.stack),
      authPlugin: "kubelogin",
      // AKS ships managed-csi as the default class and reconciles its built-in classes, so Pulumi does
      // not create, demote or patch any StorageClass. The handoff still reports managed-csi.
      storage: { provisioner: AKS_STORAGE_PROVISIONER, adopt: "existing" },
      caBundlePem: gateway.caBundlePem,
    }).handoff;
  }
  return undefined;
}
const handoff = baselineFor();

// Output names follow HANDOFF-CONTRACT.
export const clusterName = cluster.clusterName;
export const kubeconfig = pulumi.secret(cluster.kubeconfig);
export const cni = cluster.cni;
export const defaultStorageClass = cluster.defaultStorageClass;
export { handoff };
