import type * as pulumi from "@pulumi/pulumi";
import type { CloudProvider, ClusterHandoff, ClusterResult, ClusterSpec } from "../types.js";
import { Handoff } from "./handoff.js";
import { Namespaces } from "./namespaces.js";
import { NodePrep } from "./nodeprep.js";
import { Storage } from "./storage.js";

export interface BaselineArgs {
  spec: ClusterSpec;
  cluster: ClusterResult;
  provider: CloudProvider;
  kubeContext: pulumi.Input<string>;
  authPlugin: ClusterHandoff["kubeconfig"]["authPlugin"];
  storage: {
    provisioner: string;
    parameters?: Record<string, string>;
    demoteDefaults?: string[];
    /** "existing": the cloud owns and reconciles the class (AKS managed-csi), so Pulumi does not create it. */
    adopt?: "existing";
  };
  caBundlePem: pulumi.Input<string>;
}

/** Cloud-agnostic baseline: namespaces, node-prep, default StorageClass, handoff. */
export function applyBaseline(args: BaselineArgs): Handoff {
  const k8sProvider = args.cluster.k8sProvider;
  const namespaces = new Namespaces("baseline", { provider: k8sProvider });
  new NodePrep("node-prep", { provider: k8sProvider, namespace: namespaces.iac });
  if (args.storage.adopt !== "existing") {
    new Storage("storage", {
      provider: k8sProvider,
      name: args.cluster.defaultStorageClass,
      provisioner: args.storage.provisioner,
      parameters: args.storage.parameters,
      makeDefault: true,
      demoteDefaults: args.storage.demoteDefaults,
    });
  }
  return new Handoff(
    "handoff",
    {
      spec: args.spec,
      cluster: args.cluster,
      provider: args.provider,
      k8sProvider,
      kubeContext: args.kubeContext,
      authPlugin: args.authPlugin,
      storageProvisioner: args.storage.provisioner,
      caBundlePem: args.caBundlePem,
    },
    { dependsOn: [namespaces] },
  );
}
