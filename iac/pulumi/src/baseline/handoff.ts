import * as k8s from "@pulumi/kubernetes";
import * as pulumi from "@pulumi/pulumi";
import { KubeclawComponent } from "../components.js";
import type {
  AuthPlugin,
  CloudProvider,
  ClusterHandoff,
  ClusterResult,
  ClusterSpec,
} from "../types.js";
import { IAC_NAMESPACE, MANAGED_BY_LABEL, MANAGED_BY_VALUE } from "./namespaces.js";

/** Names fixed by HANDOFF-CONTRACT sections 2 and 6. */
export const OBJECTSTORE_SECRET_NAME = "kubeclaw-objectstore-credentials";
export const OBJECTSTORE_ACCESS_KEY = "accessKey";
export const OBJECTSTORE_SECRET_KEY = "secretKey";
export const OBJECTSTORE_CA_NAME = "kubeclaw-objectstore-ca";
export const OBJECTSTORE_CA_KEY = "ca.crt";
export const HANDOFF_API_VERSION = "kubeclaw.ai/iac/v1alpha1";

export interface HandoffArgs {
  spec: ClusterSpec;
  cluster: ClusterResult;
  provider: CloudProvider;
  /** Kubernetes provider the Secret and ConfigMap are created with. */
  k8sProvider?: k8s.Provider;
  /** Resolved control-plane version, e.g. 1.37.0-gke.1. Falls back to spec.k8sVersion. */
  k8sVersion?: pulumi.Input<string>;
  kubeContext: pulumi.Input<string>;
  authPlugin: AuthPlugin;
  /** CSI provisioner of the default StorageClass, e.g. pd.csi.storage.gke.io. */
  storageProvisioner: string;
  /** PEM bundle for the object-store endpoint (the client has no system roots). */
  caBundlePem: pulumi.Input<string>;
  prefix?: string;
  encryption?: { mode: "SSE-S3" | "SSE-KMS"; kmsKeyId?: string };
  retentionDays?: number;
  /** Injected for deterministic tests. */
  now?: () => Date;
}

/** Pure mapping of the spec/profile onto the contract's nodePools array. */
export function handoffNodePools(
  spec: ClusterSpec,
  provider: CloudProvider,
): ClusterHandoff["nodePools"] {
  return spec.pools.map((p) => ({
    name: p.spot ? "workers-spot" : p.role,
    role: p.spot ? ("workers-spot" as const) : p.role,
    machineType: provider.machineType(p),
    min: p.minNodes,
    max: p.maxNodes,
    labels: p.labels,
    taints: p.taints.map((t) => `${t.key}=${t.value}:${t.effect}`),
  }));
}

/**
 * Creates the object-store credentials Secret and CA ConfigMap in the IaC namespace and
 * exposes the ClusterHandoff object (no secret values: only references to the Secret).
 */
export class Handoff extends KubeclawComponent {
  public readonly credentialsSecret: k8s.core.v1.Secret;
  public readonly caConfigMap: k8s.core.v1.ConfigMap;
  public readonly handoff: pulumi.Output<ClusterHandoff>;

  constructor(name: string, args: HandoffArgs, opts?: pulumi.ComponentResourceOptions) {
    super("baseline", "Handoff", name, opts);
    const child = { parent: this, provider: args.k8sProvider };
    const labels = { [MANAGED_BY_LABEL]: MANAGED_BY_VALUE };
    const os = args.cluster.objectStore;

    this.credentialsSecret = new k8s.core.v1.Secret(
      `${name}-objectstore-credentials`,
      {
        metadata: { name: OBJECTSTORE_SECRET_NAME, namespace: IAC_NAMESPACE, labels },
        type: "Opaque",
        stringData: {
          [OBJECTSTORE_ACCESS_KEY]: pulumi
            .secret(os.credentials)
            .apply((c) => c[OBJECTSTORE_ACCESS_KEY] ?? ""),
          [OBJECTSTORE_SECRET_KEY]: pulumi
            .secret(os.credentials)
            .apply((c) => c[OBJECTSTORE_SECRET_KEY] ?? ""),
        },
      },
      child,
    );

    this.caConfigMap = new k8s.core.v1.ConfigMap(
      `${name}-objectstore-ca`,
      {
        metadata: { name: OBJECTSTORE_CA_NAME, namespace: IAC_NAMESPACE, labels },
        data: { [OBJECTSTORE_CA_KEY]: args.caBundlePem },
      },
      child,
    );

    const { spec } = args;
    const nodePools = handoffNodePools(spec, args.provider);
    const now = args.now ?? (() => new Date());
    this.handoff = pulumi
      .all([
        args.cluster.clusterName,
        args.k8sVersion ?? spec.k8sVersion,
        args.kubeContext,
        os.endpoint,
        os.bucket,
        os.region,
      ])
      .apply(([clusterName, k8sVersion, context, endpoint, bucket, region]): ClusterHandoff => ({
        apiVersion: HANDOFF_API_VERSION,
        kind: "ClusterHandoff",
        cloud: spec.cloud,
        region: spec.region,
        zones: spec.zones,
        clusterName,
        stack: spec.stack,
        k8sVersion,
        cni: args.cluster.cni,
        sizeProfile: spec.size,
        // handoff.sh rewrites the path to the absolute location it writes.
        kubeconfig: {
          path: `~/.kubeclaw/clusters/${spec.stack}.kubeconfig`,
          context,
          authPlugin: args.authPlugin,
        },
        defaultStorageClass: {
          name: args.cluster.defaultStorageClass,
          provisioner: args.storageProvisioner,
        },
        objectStore: {
          endpoint,
          bucket,
          region,
          prefix: args.prefix ?? "kubeclaw/snapshots/",
          pathStyle: true,
          encryption: args.encryption ?? { mode: "SSE-S3" },
          credentialsSecretRef: {
            namespace: IAC_NAMESPACE,
            name: OBJECTSTORE_SECRET_NAME,
            accessKeyKey: OBJECTSTORE_ACCESS_KEY,
            secretKeyKey: OBJECTSTORE_SECRET_KEY,
          },
          caBundleRef: {
            namespace: IAC_NAMESPACE,
            name: OBJECTSTORE_CA_NAME,
            key: OBJECTSTORE_CA_KEY,
            kind: "ConfigMap",
          },
          retentionDays: args.retentionDays ?? 7,
        },
        nodePools,
        namespaces: { iac: IAC_NAMESPACE },
        generatedAt: now().toISOString(),
      }));
    this.registerOutputs({ handoff: this.handoff });
  }
}
