/**
 * Kubeconfig for an AKS cluster. Exec auth only, through kubelogin with the operator's `az login` session:
 * no static token, client key or password is ever written (works with local accounts disabled). The cluster
 * CA is public cert material. Output is a Pulumi secret.
 *
 * The server URL comes from the cluster FQDN. The CA is read from the user-credentials kubeconfig that AKS
 * returns (listManagedClusterUserCredentials); only its `certificate-authority-data` is used.
 */
import * as azure from "@pulumi/azure-native";
import * as pulumi from "@pulumi/pulumi";

export const AKS_AUTH_COMMAND = "kubelogin";
/** Well-known application ID of the AKS Entra server app (Microsoft Learn: kubelogin / AKS Entra integration). */
export const AKS_AAD_SERVER_APP_ID = "6dae42f8-4368-4678-94ff-3960e28e3630";

export function aksContextName(clusterName: string): string {
  return clusterName;
}

/** First `certificate-authority-data` value in a kubeconfig document. */
export function extractCaData(kubeconfig: string): string {
  const m = /certificate-authority-data:\s*"?([A-Za-z0-9+/=]+)"?/.exec(kubeconfig);
  if (!m) throw new Error("AKS user kubeconfig has no certificate-authority-data");
  return m[1]!;
}

export interface AksKubeconfigArgs {
  context: string;
  server: string;
  caCertificate: string;
}

/** Pure: JSON is valid YAML, so output is stable and dependency-free. */
export function buildAksKubeconfig(a: AksKubeconfigArgs): string {
  const doc = {
    apiVersion: "v1",
    kind: "Config",
    "current-context": a.context,
    clusters: [
      {
        name: a.context,
        cluster: { server: a.server, "certificate-authority-data": a.caCertificate },
      },
    ],
    contexts: [{ name: a.context, context: { cluster: a.context, user: a.context } }],
    users: [
      {
        name: a.context,
        user: {
          exec: {
            apiVersion: "client.authentication.k8s.io/v1beta1",
            command: AKS_AUTH_COMMAND,
            args: ["get-token", "--login", "azurecli", "--server-id", AKS_AAD_SERVER_APP_ID],
            installHint:
              "Install kubelogin and run `az login`: https://azure.github.io/kubelogin/install.html",
            interactiveMode: "Never",
          },
        },
      },
    ],
  };
  return JSON.stringify(doc, null, 2);
}

export interface AksKubeconfigInputs {
  context: string;
  resourceGroupName: pulumi.Input<string>;
  clusterName: pulumi.Input<string>;
  /** Public FQDN, or the private FQDN for a private cluster. */
  fqdn: pulumi.Input<string>;
}

/** Secret output. The credentials invoke runs after the cluster exists (its inputs are cluster outputs). */
export function aksKubeconfig(args: AksKubeconfigInputs): pulumi.Output<string> {
  const creds = pulumi
    .all([args.resourceGroupName, args.clusterName])
    .apply(([resourceGroupName, resourceName]) =>
      azure.containerservice.listManagedClusterUserCredentials({ resourceGroupName, resourceName }),
    );
  return pulumi.secret(
    pulumi.all([creds, args.fqdn]).apply(([c, fqdn]) => {
      const first = c.kubeconfigs?.[0]?.value;
      if (!first) throw new Error("AKS returned no user kubeconfig");
      const text = Buffer.from(first, "base64").toString("utf8");
      return buildAksKubeconfig({
        context: args.context,
        server: `https://${fqdn}:443`,
        caCertificate: extractCaData(text),
      });
    }),
  );
}
