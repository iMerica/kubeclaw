import * as k8s from "@pulumi/kubernetes";
import * as pulumi from "@pulumi/pulumi";
import { KubeclawComponent } from "../components.js";

/** Dedicated IaC namespace (not a KubeClaw namespace, per ADR-IAC-002). */
export const IAC_NAMESPACE = "kubeclaw-iac-system";

/** Namespaces the IaC may create (HANDOFF-CONTRACT section 6). Everything else belongs to kubeclaw. */
export const IAC_OWNED_NAMESPACES: readonly string[] = [IAC_NAMESPACE];

export const MANAGED_BY_LABEL = "app.kubernetes.io/managed-by";
export const MANAGED_BY_VALUE = "kubeclaw-iac";

export interface NamespacesArgs {
  provider?: k8s.Provider;
}

/**
 * Creates only the IaC-owned namespaces. No PodSecurity labels: the contract assigns none
 * to the IaC (node-prep needs privileged). Never creates ate-system, kubeclaw-workers, etc.
 */
export class Namespaces extends KubeclawComponent {
  public readonly iac: k8s.core.v1.Namespace;

  constructor(name: string, args: NamespacesArgs = {}, opts?: pulumi.ComponentResourceOptions) {
    super("baseline", "Namespaces", name, opts);
    this.iac = new k8s.core.v1.Namespace(
      `${name}-iac`,
      { metadata: { name: IAC_NAMESPACE, labels: { [MANAGED_BY_LABEL]: MANAGED_BY_VALUE } } },
      { parent: this, provider: args.provider },
    );
    this.registerOutputs({ iac: this.iac.metadata.name });
  }
}
