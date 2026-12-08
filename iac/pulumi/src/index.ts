// Entrypoint: config -> spec -> provider -> cluster -> baseline -> handoff outputs.
import * as pulumi from "@pulumi/pulumi";
import { parseStackConfig } from "./config.js";
import { applyBaseline } from "./baseline/index.js";
import { getProvider } from "./providers/registry.js";
import { KubeclawCluster } from "./components.js";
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

// The baseline is wired for gcp (Wave 3) and the local pseudo-provider. aws lands in Wave 4.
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
  return undefined;
}
const handoff = baselineFor();

// Output names follow HANDOFF-CONTRACT.
export const clusterName = cluster.clusterName;
export const kubeconfig = pulumi.secret(cluster.kubeconfig);
export const cni = cluster.cni;
export const defaultStorageClass = cluster.defaultStorageClass;
export { handoff };
