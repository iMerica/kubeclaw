/**
 * Kubeconfig for an EKS cluster (Phase 4.5). Exec auth only: `aws eks get-token` mints short-lived
 * tokens from the operator's own AWS credentials. No static token, client key or password is ever
 * written. The cluster CA is public cert material, not a credential. Output is a Pulumi secret.
 */
import * as pulumi from "@pulumi/pulumi";

export const EKS_AUTH_COMMAND = "aws";

/** Context name: the ARN convention `aws eks update-kubeconfig` uses. */
export function eksContextName(region: string, accountId: string, clusterName: string): string {
  return `arn:aws:eks:${region}:${accountId}:cluster/${clusterName}`;
}

export interface EksKubeconfigArgs {
  context: string;
  clusterName: string;
  region: string;
  endpoint: pulumi.Input<string>;
  /** Base64 PEM cluster CA (`certificateAuthority.data`). */
  caCertificate: pulumi.Input<string>;
}

/** Pure: builds the kubeconfig (JSON is valid YAML, so output is stable and dependency-free). */
export function buildEksKubeconfig(a: {
  context: string;
  clusterName: string;
  region: string;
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
        cluster: { server: a.endpoint, "certificate-authority-data": a.caCertificate },
      },
    ],
    contexts: [{ name: a.context, context: { cluster: a.context, user: a.context } }],
    users: [
      {
        name: a.context,
        user: {
          exec: {
            apiVersion: "client.authentication.k8s.io/v1beta1",
            command: EKS_AUTH_COMMAND,
            args: ["eks", "get-token", "--cluster-name", a.clusterName, "--region", a.region],
            installHint:
              "Install the AWS CLI v2: https://docs.aws.amazon.com/cli/latest/userguide/",
            interactiveMode: "Never",
          },
        },
      },
    ],
  };
  return JSON.stringify(doc, null, 2);
}

/** Secret output. */
export function eksKubeconfig(args: EksKubeconfigArgs): pulumi.Output<string> {
  return pulumi.secret(
    pulumi
      .all([args.endpoint, args.caCertificate])
      .apply(([endpoint, caCertificate]) =>
        buildEksKubeconfig({ ...args, endpoint, caCertificate }),
      ),
  );
}
