import * as pulumi from "@pulumi/pulumi";

export type ComponentArea = "cluster" | "network" | "nodepool" | "objectstore" | "baseline";

/** Builds the Pulumi type token `kubeclaw:<area>:<Name>`. */
export function componentType(area: ComponentArea, name: string): string {
  if (!/^[A-Z][A-Za-z0-9]*$/.test(name))
    throw new Error(`component name must be PascalCase: ${name}`);
  return `kubeclaw:${area}:${name}`;
}

/** Base class: every KubeClaw IaC component uses `kubeclaw:<area>:<Name>` types. */
export abstract class KubeclawComponent extends pulumi.ComponentResource {
  protected constructor(
    area: ComponentArea,
    name: string,
    resourceName: string,
    opts?: pulumi.ComponentResourceOptions,
  ) {
    super(componentType(area, name), resourceName, {}, opts);
  }
}

/** Root component. Providers parent their resources under it. */
export class KubeclawCluster extends KubeclawComponent {
  constructor(stack: string, opts?: pulumi.ComponentResourceOptions) {
    super("cluster", "Cluster", stack, opts);
  }
}
