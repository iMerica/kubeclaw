import * as k8s from "@pulumi/kubernetes";
import * as pulumi from "@pulumi/pulumi";
import { KubeclawComponent } from "../components.js";

export const DEFAULT_CLASS_ANNOTATION = "storageclass.kubernetes.io/is-default-class";

export interface StorageInput {
  /** StorageClass name, e.g. standard-rwo (GKE) or gp3 (EKS). */
  name: string;
  /** CSI provisioner, e.g. pd.csi.storage.gke.io or ebs.csi.aws.com. */
  provisioner: string;
  parameters?: Record<string, string>;
  /** When true this class is the cluster default. */
  makeDefault: boolean;
  /** Pre-existing default classes (cloud-provided) to demote so exactly one default remains. */
  demoteDefaults?: string[];
}

export interface StorageArgs extends StorageInput {
  provider?: k8s.Provider;
}

/** Guarantees exactly one default CSI StorageClass (preflight `storage-class`). */
export class Storage extends KubeclawComponent {
  public readonly storageClass: k8s.storage.v1.StorageClass;

  constructor(name: string, args: StorageArgs, opts?: pulumi.ComponentResourceOptions) {
    super("baseline", "Storage", name, opts);
    const child = { parent: this, provider: args.provider };

    this.storageClass = new k8s.storage.v1.StorageClass(
      `${name}-class`,
      {
        metadata: {
          name: args.name,
          annotations: { [DEFAULT_CLASS_ANNOTATION]: String(args.makeDefault) },
          labels: { "app.kubernetes.io/managed-by": "kubeclaw-iac" },
        },
        provisioner: args.provisioner,
        parameters: args.parameters,
        volumeBindingMode: "WaitForFirstConsumer",
        allowVolumeExpansion: true,
        reclaimPolicy: "Delete",
      },
      child,
    );

    if (args.makeDefault) {
      for (const other of new Set(args.demoteDefaults ?? [])) {
        if (other === args.name) continue;
        new k8s.storage.v1.StorageClassPatch(
          `${name}-demote-${other}`,
          {
            metadata: {
              name: other,
              annotations: {
                [DEFAULT_CLASS_ANNOTATION]: "false",
                // Cloud-provided classes are owned by other field managers (kubectl, addons).
                "pulumi.com/patchForce": "true",
              },
            },
          },
          { ...child, dependsOn: [this.storageClass] },
        );
      }
    }
    this.registerOutputs({ storageClass: this.storageClass.metadata.name });
  }
}
