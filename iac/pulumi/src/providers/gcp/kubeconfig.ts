/**
 * Kubeconfig for a GKE cluster (Phase 3.5). Exec auth only: `gke-gcloud-auth-plugin` fetches
 * short-lived tokens from the operator's own gcloud/ADC credentials. No static token, client key,
 * or password is ever written. The cluster CA is public cert material, not a credential.
 */
import * as pulumi from "@pulumi/pulumi";

export const GKE_AUTH_PLUGIN = "gke-gcloud-auth-plugin";

export function gkeContextName(project: string, location: string, clusterName: string): string {
  return `gke_${project}_${location}_${clusterName}`;
}

export interface GkeKubeconfigArgs {
  context: string;
  endpoint: pulumi.Input<string>;
  /** Base64 PEM cluster CA (`masterAuth.clusterCaCertificate`). */
  caCertificate: pulumi.Input<string>;
}

/** Pure: builds the kubeconfig YAML (JSON is valid YAML, so output is stable and dependency-free). */
export function buildGkeKubeconfig(a: {
  context: string;
  endpoint: string;
  caCertificate: string;
}): string {
  const doc = {
    apiVersion: "v1",
    kind: "Config",
    "current-context": a.context,
    clusters: [
      {
        name: a.context,
        cluster: {
          server: `https://${a.endpoint}`,
          "certificate-authority-data": a.caCertificate,
        },
      },
    ],
    contexts: [{ name: a.context, context: { cluster: a.context, user: a.context } }],
    users: [
      {
        name: a.context,
        user: {
          exec: {
            apiVersion: "client.authentication.k8s.io/v1beta1",
            command: GKE_AUTH_PLUGIN,
            installHint:
              "Install gke-gcloud-auth-plugin: gcloud components install gke-gcloud-auth-plugin",
            provideClusterInfo: true,
            interactiveMode: "Never",
          },
        },
      },
    ],
  };
  return JSON.stringify(doc, null, 2);
}

/** Secret output. */
export function gkeKubeconfig(args: GkeKubeconfigArgs): pulumi.Output<string> {
  return pulumi.secret(
    pulumi
      .all([args.endpoint, args.caCertificate])
      .apply(([endpoint, caCertificate]) =>
        buildGkeKubeconfig({ context: args.context, endpoint, caCertificate }),
      ),
  );
}
