/**
 * In-cluster S3 gateway over Azure Blob (Phase 6.3, ADR-IAC-007). An IaC-owned cluster add-on in the
 * `iac-s3proxy` namespace, same status as Cluster Autoscaler on EKS. It is not a KubeClaw component.
 *
 * Design (all S3Proxy facts below are from gaul/s3proxy tag s3proxy-4.3.0: README, wiki, run-docker-container.sh):
 *  - Image andrewgaul/s3proxy 4.3.0, pinned by index digest (Docker Hub registry API, tag 4.3.0, 2026-11-28).
 *  - Client side: `s3proxy.authorization=aws-v4` (SigV4). No `s3proxy.virtual-host` is set, so addressing is
 *    path-style. The static S3 key pair is generated here (random, Pulumi secrets) and goes to the handoff Secret.
 *  - TLS: S3Proxy terminates HTTPS (`s3proxy.secure-endpoint`, keystore). The server certificate is signed by an
 *    IaC-generated CA (tls provider, ECDSA P-256). The CA certificate is exposed as `caBundlePem` for the
 *    existing `kubeclaw-objectstore-ca` ConfigMap; the CA key never enters the cluster. S3Proxy needs a keystore,
 *    not PEM, so an init container converts tls.key + tls.crt to PKCS12 with openssl.
 *  - Backend: `jclouds.provider=azureblob`. `s3proxy.azureblob.auth=default` (DefaultAzureCredential, which picks
 *    up Workload Identity) is the preferred mode; `key` (account key) is the fallback. The image's Docker script
 *    has no variable for azureblob.auth, so it is passed as a system property through S3PROXY_JAVA_OPTS
 *    (the script documents that -D flags override the properties file).
 *  - Listens on 8443 (non-root cannot bind 443); the Service exposes 443.
 *
 * Unverified, prove live in 6.4: non-root start of the image with a read-only root filesystem; PKCS12 keystore
 * accepted by Jetty; Workload Identity token exchange from the pod; SigV4 with an arbitrary region string;
 * multipart upload and ETag handling through the KubeClaw client (azureblob ETag is not MD5); the Storage
 * network rule admitting the node subnet.
 */
import { createHash } from "node:crypto";
import * as k8s from "@pulumi/kubernetes";
import * as pulumi from "@pulumi/pulumi";
import * as random from "@pulumi/random";
import * as tls from "@pulumi/tls";
import type { ObjectStoreResult } from "../../types.js";
import {
  AzureBlobStore,
  S3PROXY_NAMESPACE,
  S3PROXY_SERVICE_ACCOUNT,
  type AzureBlobStoreArgs,
} from "./objectstore.js";

/** Source: https://hub.docker.com/v2/repositories/andrewgaul/s3proxy/tags/4.3.0 (digest of the multi-arch index). */
export const S3PROXY_IMAGE =
  "docker.io/andrewgaul/s3proxy:4.3.0@sha256:5158d3f0ffb7412b44017819219e2b261bfad2ea2e94d845ce6306a40a30fc1b";
/** openssl only (keystore conversion). Source: https://hub.docker.com/v2/repositories/alpine/openssl/tags/3.5.10 */
export const OPENSSL_IMAGE =
  "docker.io/alpine/openssl:3.5.10@sha256:397a274428e17bcddd5c4b3a9d8d7ae8c37fe478ccba90456c4e2354153f86b0";
export const S3PROXY_NAME = "s3proxy";
export const S3PROXY_PORT = 8443;
export const S3PROXY_SERVICE_PORT = 443;
const RUN_AS = 10001;
const CA_VALIDITY_HOURS = 24 * 365 * 10;
const CERT_VALIDITY_HOURS = 24 * 365;
const CERT_RENEW_HOURS = 24 * 30;

/** In-cluster DNS name of the Service (the TLS certificate names it). */
export const s3proxyHost = (namespace: string = S3PROXY_NAMESPACE): string =>
  `${S3PROXY_NAME}.${namespace}.svc.cluster.local`;

export interface S3ProxyGatewayArgs extends AzureBlobStoreArgs {
  k8sProvider: k8s.Provider;
  /** Default 1 for small, 2 otherwise (stateless). */
  replicas?: number;
  /** Override the pinned image (tests, mirrors). Keep a digest. */
  image?: string;
}

export class S3ProxyGateway extends pulumi.ComponentResource {
  public readonly blob: AzureBlobStore;
  public readonly namespace: k8s.core.v1.Namespace;
  public readonly deployment: k8s.apps.v1.Deployment;
  public readonly service: k8s.core.v1.Service;
  public readonly caKey: tls.PrivateKey;
  public readonly caCert: tls.SelfSignedCert;
  /** PEM of the IaC CA: the bundle KubeClaw must trust (kubeclaw-objectstore-ca). */
  public readonly caBundlePem: pulumi.Output<string>;
  public readonly result: ObjectStoreResult;

  constructor(name: string, args: S3ProxyGatewayArgs, opts?: pulumi.ComponentResourceOptions) {
    super("kubeclaw:azure:S3ProxyGateway", name, {}, opts);
    const { spec } = args;
    const wi = (args.authMode ?? "workload-identity") === "workload-identity";
    const ns = S3PROXY_NAMESPACE;
    const host = s3proxyHost(ns);
    const labels = {
      "app.kubernetes.io/name": S3PROXY_NAME,
      "app.kubernetes.io/component": "object-store-gateway",
      "app.kubernetes.io/managed-by": "kubeclaw-iac",
    };
    const selector = { "app.kubernetes.io/name": S3PROXY_NAME };
    const kchild = { parent: this, provider: args.k8sProvider };

    this.blob = new AzureBlobStore(`${name}-blob`, args, { parent: this });

    // Static S3 keys (client side), keystore password.
    const accessKey = new random.RandomString(
      `${name}-access-key`,
      { length: 20, upper: true, lower: false, numeric: true, special: false },
      { parent: this },
    );
    const secretKey = new random.RandomPassword(
      `${name}-secret-key`,
      { length: 40, special: false },
      { parent: this },
    );
    const keystorePassword = new random.RandomPassword(
      `${name}-keystore-password`,
      { length: 32, special: false },
      { parent: this },
    );

    // IaC CA and server certificate.
    this.caKey = new tls.PrivateKey(
      `${name}-ca-key`,
      { algorithm: "ECDSA", ecdsaCurve: "P256" },
      { parent: this },
    );
    this.caCert = new tls.SelfSignedCert(
      `${name}-ca`,
      {
        privateKeyPem: this.caKey.privateKeyPem,
        isCaCertificate: true,
        validityPeriodHours: CA_VALIDITY_HOURS,
        subject: { commonName: `KubeClaw IaC object store CA (${spec.stack})` },
        allowedUses: ["cert_signing", "crl_signing"],
      },
      { parent: this },
    );
    const serverKey = new tls.PrivateKey(
      `${name}-server-key`,
      { algorithm: "ECDSA", ecdsaCurve: "P256" },
      { parent: this },
    );
    const csr = new tls.CertRequest(
      `${name}-server-csr`,
      {
        privateKeyPem: serverKey.privateKeyPem,
        subject: { commonName: host },
        dnsNames: [host, `${S3PROXY_NAME}.${ns}.svc`, S3PROXY_NAME],
      },
      { parent: this },
    );
    const serverCert = new tls.LocallySignedCert(
      `${name}-server-cert`,
      {
        certRequestPem: csr.certRequestPem,
        caPrivateKeyPem: this.caKey.privateKeyPem,
        caCertPem: this.caCert.certPem,
        validityPeriodHours: CERT_VALIDITY_HOURS,
        earlyRenewalHours: CERT_RENEW_HOURS,
        allowedUses: ["digital_signature", "server_auth"],
      },
      { parent: this },
    );
    this.caBundlePem = this.caCert.certPem;

    this.namespace = new k8s.core.v1.Namespace(
      `${name}-ns`,
      {
        metadata: {
          name: ns,
          labels: { ...labels, "pod-security.kubernetes.io/enforce": "restricted" },
        },
      },
      kchild,
    );
    const nsOpts = { ...kchild, dependsOn: [this.namespace] };

    const tlsSecret = new k8s.core.v1.Secret(
      `${name}-tls`,
      {
        metadata: { name: `${S3PROXY_NAME}-tls`, namespace: ns, labels },
        type: "Opaque",
        stringData: {
          "tls.crt": serverCert.certPem,
          "tls.key": serverKey.privateKeyPem,
          "ca.crt": this.caCert.certPem,
        },
      },
      nsOpts,
    );
    const configSecret = new k8s.core.v1.Secret(
      `${name}-config`,
      {
        metadata: { name: `${S3PROXY_NAME}-config`, namespace: ns, labels },
        type: "Opaque",
        stringData: {
          S3PROXY_IDENTITY: accessKey.result,
          S3PROXY_CREDENTIAL: secretKey.result,
          S3PROXY_KEYSTORE_PASSWORD: keystorePassword.result,
          // Account key only in the fallback mode.
          ...(this.blob.accountKey ? { JCLOUDS_CREDENTIAL: this.blob.accountKey } : {}),
        },
      },
      nsOpts,
    );

    const sa = new k8s.core.v1.ServiceAccount(
      `${name}-sa`,
      {
        metadata: {
          name: S3PROXY_SERVICE_ACCOUNT,
          namespace: ns,
          labels,
          annotations: wi
            ? { "azure.workload.identity/client-id": this.blob.identity.clientId }
            : {},
        },
        automountServiceAccountToken: false,
      },
      nsOpts,
    );

    const secretEnv = (key: string) => ({
      name: key,
      valueFrom: { secretKeyRef: { name: `${S3PROXY_NAME}-config`, key } },
    });
    const containerSecurity = {
      allowPrivilegeEscalation: false,
      readOnlyRootFilesystem: true,
      runAsNonRoot: true,
      runAsUser: RUN_AS,
      capabilities: { drop: ["ALL"] },
      seccompProfile: { type: "RuntimeDefault" },
    };
    const configHash = pulumi
      .all([serverCert.certPem, accessKey.result, secretKey.result, keystorePassword.result])
      .apply(([c, a, s, k]) => createHash("sha256").update([c, a, s, k].join("\n")).digest("hex"));

    this.deployment = new k8s.apps.v1.Deployment(
      `${name}-deploy`,
      {
        metadata: { name: S3PROXY_NAME, namespace: ns, labels },
        spec: {
          replicas: args.replicas ?? (spec.size === "small" ? 1 : 2),
          selector: { matchLabels: selector },
          strategy: { type: "RollingUpdate", rollingUpdate: { maxUnavailable: 0, maxSurge: 1 } },
          template: {
            metadata: {
              labels: { ...labels, ...(wi ? { "azure.workload.identity/use": "true" } : {}) },
              annotations: { "checksum/config": configHash },
            },
            spec: {
              serviceAccountName: S3PROXY_SERVICE_ACCOUNT,
              automountServiceAccountToken: false,
              securityContext: {
                runAsNonRoot: true,
                runAsUser: RUN_AS,
                runAsGroup: RUN_AS,
                fsGroup: RUN_AS,
                seccompProfile: { type: "RuntimeDefault" },
              },
              affinity: {
                podAntiAffinity: {
                  preferredDuringSchedulingIgnoredDuringExecution: [
                    {
                      weight: 100,
                      podAffinityTerm: {
                        topologyKey: "kubernetes.io/hostname",
                        labelSelector: { matchLabels: selector },
                      },
                    },
                  ],
                },
              },
              initContainers: [
                {
                  name: "keystore",
                  image: OPENSSL_IMAGE,
                  command: ["openssl"],
                  args: [
                    "pkcs12",
                    "-export",
                    "-inkey",
                    "/tls/tls.key",
                    "-in",
                    "/tls/tls.crt",
                    "-certfile",
                    "/tls/ca.crt",
                    "-name",
                    "s3proxy",
                    "-passout",
                    "env:KEYSTORE_PASSWORD",
                    "-out",
                    "/keystore/keystore.p12",
                  ],
                  env: [
                    {
                      name: "KEYSTORE_PASSWORD",
                      valueFrom: {
                        secretKeyRef: {
                          name: `${S3PROXY_NAME}-config`,
                          key: "S3PROXY_KEYSTORE_PASSWORD",
                        },
                      },
                    },
                  ],
                  securityContext: containerSecurity,
                  resources: {
                    requests: { cpu: "10m", memory: "16Mi" },
                    limits: { memory: "64Mi" },
                  },
                  volumeMounts: [
                    { name: "tls", mountPath: "/tls", readOnly: true },
                    { name: "keystore", mountPath: "/keystore" },
                  ],
                },
              ],
              containers: [
                {
                  name: S3PROXY_NAME,
                  image: args.image ?? S3PROXY_IMAGE,
                  ports: [{ name: "https", containerPort: S3PROXY_PORT }],
                  env: [
                    { name: "S3PROXY_AUTHORIZATION", value: "aws-v4" },
                    { name: "S3PROXY_ENDPOINT", value: "" },
                    { name: "S3PROXY_SECURE_ENDPOINT", value: `https://0.0.0.0:${S3PROXY_PORT}` },
                    { name: "S3PROXY_KEYSTORE_PATH", value: "/keystore/keystore.p12" },
                    secretEnv("S3PROXY_KEYSTORE_PASSWORD"),
                    secretEnv("S3PROXY_IDENTITY"),
                    secretEnv("S3PROXY_CREDENTIAL"),
                    { name: "JCLOUDS_PROVIDER", value: "azureblob" },
                    { name: "JCLOUDS_ENDPOINT", value: this.blob.blobEndpoint },
                    // WI: no account identity or key. Fallback: account name + key from the Secret.
                    { name: "JCLOUDS_IDENTITY", value: wi ? "" : this.blob.accountName },
                    ...(wi
                      ? [{ name: "JCLOUDS_CREDENTIAL", value: "" }]
                      : [secretEnv("JCLOUDS_CREDENTIAL")]),
                    {
                      name: "S3PROXY_JAVA_OPTS",
                      value: `-Ds3proxy.azureblob.auth=${wi ? "default" : "key"}`,
                    },
                  ],
                  securityContext: containerSecurity,
                  resources: {
                    requests: { cpu: "250m", memory: "512Mi" },
                    limits: { memory: "1Gi" },
                  },
                  startupProbe: {
                    httpGet: { path: "/healthz", port: "https", scheme: "HTTPS" },
                    periodSeconds: 5,
                    failureThreshold: 30,
                  },
                  readinessProbe: {
                    httpGet: { path: "/healthz", port: "https", scheme: "HTTPS" },
                    periodSeconds: 10,
                  },
                  livenessProbe: {
                    httpGet: { path: "/healthz", port: "https", scheme: "HTTPS" },
                    periodSeconds: 20,
                    failureThreshold: 3,
                  },
                  volumeMounts: [
                    { name: "keystore", mountPath: "/keystore", readOnly: true },
                    { name: "tmp", mountPath: "/tmp" },
                  ],
                },
              ],
              volumes: [
                { name: "tls", secret: { secretName: `${S3PROXY_NAME}-tls`, defaultMode: 0o440 } },
                { name: "keystore", emptyDir: { medium: "Memory" } },
                { name: "tmp", emptyDir: {} },
              ],
            },
          },
        },
      },
      { ...nsOpts, dependsOn: [this.namespace, tlsSecret, configSecret, sa] },
    );

    this.service = new k8s.core.v1.Service(
      `${name}-svc`,
      {
        metadata: { name: S3PROXY_NAME, namespace: ns, labels },
        spec: {
          type: "ClusterIP",
          selector,
          ports: [{ name: "https", port: S3PROXY_SERVICE_PORT, targetPort: "https" }],
        },
      },
      nsOpts,
    );

    // Ingress: the S3 port only. Egress: DNS, plus 443 to the internet minus the private ranges (Blob and Entra ID).
    new k8s.networking.v1.NetworkPolicy(
      `${name}-netpol`,
      {
        metadata: { name: S3PROXY_NAME, namespace: ns, labels },
        spec: {
          podSelector: { matchLabels: selector },
          policyTypes: ["Ingress", "Egress"],
          ingress: [{ ports: [{ protocol: "TCP", port: S3PROXY_PORT }] }],
          egress: [
            {
              to: [
                {
                  namespaceSelector: {
                    matchLabels: { "kubernetes.io/metadata.name": "kube-system" },
                  },
                },
              ],
              ports: [
                { protocol: "UDP", port: 53 },
                { protocol: "TCP", port: 53 },
              ],
            },
            {
              to: [
                {
                  ipBlock: {
                    cidr: "0.0.0.0/0",
                    except: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
                  },
                },
              ],
              ports: [{ protocol: "TCP", port: 443 }],
            },
          ],
        },
      },
      nsOpts,
    );

    this.result = {
      endpoint: pulumi.output(`https://${host}`),
      bucket: this.blob.bucket,
      region: pulumi.output(spec.region),
      pathStyle: true,
      credentials: pulumi.secret(
        pulumi
          .all([accessKey.result, secretKey.result])
          .apply(([a, s]): Record<string, string> => ({ accessKey: a, secretKey: s })),
      ),
    };
    this.registerOutputs({ endpoint: this.result.endpoint, bucket: this.result.bucket });
  }
}
