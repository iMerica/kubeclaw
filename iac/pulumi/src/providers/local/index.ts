import * as fs from "node:fs";
import * as k8s from "@pulumi/kubernetes";
import * as pulumi from "@pulumi/pulumi";
import type { LocalConfig } from "../../config.js";
import type { CloudProvider, ClusterResult } from "../../types.js";

/**
 * Test-only pseudo-provider. It does NOT create a cluster: it adopts an existing kind
 * cluster through a kubeconfig file, so the shared baseline can be validated on a real
 * API server at zero cost. Reachable only with `cloud: local`.
 */
export function localMachineType(): string {
  return "kind-node";
}

/** Fake dev credentials for the local object-store Secret. Not real secrets. */
export const LOCAL_CREDENTIALS = { accessKey: "local-dev-access", secretKey: "local-dev-secret" };

export function createLocalProvider(cfg: LocalConfig): CloudProvider {
  return {
    id: "local",
    machineType: () => localMachineType(),
    provision(_spec, opts): ClusterResult {
      const kubeconfig = fs.readFileSync(cfg.kubeconfig, "utf8");
      const k8sProvider = new k8s.Provider(
        "local-kind",
        { kubeconfig, context: cfg.context },
        opts,
      );
      return {
        clusterName: pulumi.output(cfg.clusterName),
        kubeconfig: pulumi.secret(kubeconfig),
        k8sProvider,
        cni: "kindnet",
        defaultStorageClass: cfg.storageClass,
        objectStore: {
          endpoint: pulumi.output(cfg.s3Endpoint),
          bucket: pulumi.output(cfg.bucket),
          region: pulumi.output(cfg.region),
          pathStyle: true,
          credentials: pulumi.secret<Record<string, string>>({ ...LOCAL_CREDENTIALS }),
        },
      };
    },
  };
}
