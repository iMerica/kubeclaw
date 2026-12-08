// Entrypoint: config -> spec -> provider -> cluster -> baseline -> handoff outputs.
import * as pulumi from "@pulumi/pulumi";
import { parseStackConfig } from "./config.js";
import { applyBaseline } from "./baseline/index.js";
import { getProvider } from "./providers/registry.js";
import { KubeclawCluster } from "./components.js";
import { buildClusterSpec } from "./spec.js";

const cfg = parseStackConfig(new pulumi.Config("kubeclaw").requireObject("cluster"));
const spec = buildClusterSpec(pulumi.getStack(), cfg);
const root = new KubeclawCluster(spec.stack);
const provider = getProvider(spec.cloud, cfg.local);
const cluster = provider.provision(spec, { parent: root });

// Waves 3 and 4 wire the baseline for gcp and aws (their provisioners are still stubs).
// The local pseudo-provider exercises it today.
const handoff =
  cfg.cloud === "local" && cfg.local
    ? applyBaseline({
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
      }).handoff
    : undefined;

// Output names follow HANDOFF-CONTRACT.
export const clusterName = cluster.clusterName;
export const kubeconfig = pulumi.secret(cluster.kubeconfig);
export const cni = cluster.cni;
export const defaultStorageClass = cluster.defaultStorageClass;
export { handoff };
