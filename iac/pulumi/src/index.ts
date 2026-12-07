// Entrypoint: config -> spec -> provider -> cluster -> baseline -> handoff outputs.
import * as pulumi from "@pulumi/pulumi";
import { parseStackConfig } from "./config.js";
import { applyBaseline } from "./baseline/index.js";
import { getProvider } from "./providers/registry.js";
import { buildClusterSpec } from "./spec.js";

const cfg = parseStackConfig(new pulumi.Config("kubeclaw").requireObject("cluster"));
const spec = buildClusterSpec(pulumi.getStack(), cfg);
const cluster = getProvider(spec.cloud).provision(spec);
applyBaseline();

// Output names follow HANDOFF-CONTRACT; full handoff object arrives in Phase 2.3.
export const clusterName = cluster.clusterName;
export const kubeconfig = pulumi.secret(cluster.kubeconfig);
export const cni = cluster.cni;
export const defaultStorageClass = cluster.defaultStorageClass;
