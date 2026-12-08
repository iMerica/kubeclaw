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
  S3_CA_PLACEHOLDER,
} from "./providers/aws/index.js";
import { eksContextName } from "./providers/aws/kubeconfig.js";
import { clusterLocation } from "./providers/gcp/cluster.js";
import {
  GCS_CA_PLACEHOLDER,
  GKE_DEMOTE_DEFAULTS,
  GKE_STORAGE_PROVISIONER,
} from "./providers/gcp/index.js";
import { gkeContextName } from "./providers/gcp/kubeconfig.js";
import type { ClusterHandoff } from "./types.js";
import { buildClusterSpec } from "./spec.js";

const cfg = parseStackConfig(new pulumi.Config("kubeclaw").requireObject("cluster"));
const spec = buildClusterSpec(pulumi.getStack(), cfg);
const root = new KubeclawCluster(spec.stack);
const provider = getProvider(spec.cloud, cfg.local, cfg.gcp, cfg.aws);
const cluster = provider.provision(spec, { parent: root });

// The shared baseline is wired for gcp (Wave 3), aws (Wave 4) and the local pseudo-provider.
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
      caBundlePem: cfg.gcp.caBundlePem ?? GCS_CA_PLACEHOLDER,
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
      caBundlePem: cfg.aws.caBundlePem ?? S3_CA_PLACEHOLDER,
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
