/**
 * Phase 6.3: Azure object store (ADR-IAC-007). Hardened ZRS Blob account behind an in-cluster S3Proxy.
 * Offline under Pulumi mocks; every recorded resource also runs through the whole policy pack.
 */
import * as pulumi from "@pulumi/pulumi";
import { beforeEach, describe, expect, it } from "vitest";
import { policies } from "../policy/policies/index.js";
import { runResourcePolicy, runStackPolicy, type FakeResource } from "../policy/testing.js";
import { findResources } from "./helpers/assertions.js";
import { provisionAzure, setAzureMocks } from "./helpers/azure.js";
import type { RecordedResource } from "./helpers/mocks.js";
import { containerName, storageAccountName } from "../src/providers/azure/objectstore.js";
import { OPENSSL_IMAGE, S3PROXY_IMAGE, s3proxyHost } from "../src/providers/azure/s3proxy.js";
import { buildClusterSpec } from "../src/spec.js";
import { azureOptions, azureStackConfig } from "./helpers/azure.js";

type In = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
const resources: RecordedResource[] = [];
const of = (type: string): In[] => findResources(resources, type).map((r) => r.inputs as In);
const val = <T>(o: pulumi.Output<T>) => new Promise<T>((r) => o.apply(r));
const isSecret = (o: pulumi.Output<unknown>) =>
  (o as unknown as { isSecret: Promise<boolean> }).isSecret;

const ACCOUNT = "azure-native:storage:StorageAccount";
const defaults = { objectStore: undefined } as const;

function violations(rs: RecordedResource[]): string[] {
  const fakes: FakeResource[] = rs.map((r) => ({
    type: r.type,
    name: r.name,
    props: r.inputs as Record<string, unknown>,
  }));
  return policies.flatMap((p) =>
    (enforcement(p) === "mandatory"
      ? "validateStack" in p
        ? runStackPolicy(p as never, fakes)
        : runResourcePolicy(p as never, fakes)
      : []
    ).map((m) => `${p.name}: ${m}`),
  );
}
const enforcement = (p: { enforcementLevel?: unknown }) => p.enforcementLevel;

beforeEach(async () => {
  resources.length = 0;
  await setAzureMocks(resources);
});

describe("pure naming helpers", () => {
  it("builds valid storage account and container names", () => {
    expect(storageAccountName("azure-small", "ab12cd")).toBe("kcazuresmallab12cd");
    const long = storageAccountName("a-very-long-stack-name-here", "zzzzzz");
    expect(long).toMatch(/^[a-z0-9]{3,24}$/);
    expect(long.endsWith("zzzzzz")).toBe(true);
    expect(containerName("azure-small")).toBe("azure-small-snapshots");
    expect(containerName("Azure__Prod")).toMatch(/^[a-z0-9]+(-[a-z0-9]+)*$/);
    expect(containerName("x".repeat(80)).length).toBeLessThanOrEqual(63);
  });
  it("pins images by digest", () => {
    expect(S3PROXY_IMAGE).toMatch(/^docker\.io\/andrewgaul\/s3proxy:4\.3\.0@sha256:[0-9a-f]{64}$/);
    expect(OPENSSL_IMAGE).toMatch(/@sha256:[0-9a-f]{64}$/);
    expect(s3proxyHost()).toBe("s3proxy.iac-s3proxy.svc.cluster.local");
  });
});

describe("storage account (workload identity mode, default)", () => {
  it("is ZRS, HTTPS only, TLS 1.2, private, shared-key off, subnet-only", async () => {
    await provisionAzure("azure-small", "small", {}, defaults);
    const [a] = of(ACCOUNT);
    expect(a).toMatchObject({
      kind: "StorageV2",
      sku: { name: "Standard_ZRS" },
      enableHttpsTrafficOnly: true,
      minimumTlsVersion: "TLS1_2",
      allowBlobPublicAccess: false,
      allowSharedKeyAccess: false,
      allowCrossTenantReplication: false,
    });
    expect(a!.networkRuleSet.defaultAction).toBe("Deny");
    expect(a!.networkRuleSet.virtualNetworkRules).toHaveLength(1);
    const [c] = of("azure-native:storage:BlobContainer");
    expect(c!.publicAccess).toBe("None");
    const [svc] = of("azure-native:storage:BlobServiceProperties");
    expect(svc).toMatchObject({ isVersioningEnabled: true });
    expect(svc!.deleteRetentionPolicy.enabled).toBe(true);
    const [sub] = of("azure-native:network:Subnet");
    expect(sub!.serviceEndpoints).toEqual([{ service: "Microsoft.Storage" }]);
  });

  it("lifecycle: 30d noncurrent cleanup, no live-object expiry by default", async () => {
    await provisionAzure("azure-small", "small", {}, defaults);
    const [p] = of("azure-native:storage:ManagementPolicy");
    const actions = p!.policy.rules[0].definition.actions;
    expect(actions.version.delete.daysAfterCreationGreaterThan).toBe(30);
    expect(actions.baseBlob).toBeUndefined();
  });

  it("live-object expiry only when opted in and validated", async () => {
    await provisionAzure(
      "azure-small",
      "small",
      {},
      { ...defaults, s3proxy: { retentionDays: 14 } },
    );
    const [p] = of("azure-native:storage:ManagementPolicy");
    expect(
      p!.policy.rules[0].definition.actions.baseBlob.delete.daysAfterModificationGreaterThan,
    ).toBe(14);
  });

  it("scopes RBAC to the container (data) and account (delegator only), with a federated credential", async () => {
    await provisionAzure("azure-small", "small", {}, defaults);
    const roles = findResources(resources, "azure-native:authorization:RoleAssignment");
    const contributor = roles.find((r) => r.name.endsWith("blob-contributor"))!.inputs as In;
    const delegator = roles.find((r) => r.name.endsWith("blob-delegator"))!.inputs as In;
    expect(contributor["roleDefinitionId"]).toContain("ba92f5b4-2d11-453d-a403-e96b0029c9fe");
    expect(contributor["scope"]).toContain("container-id");
    expect(delegator["roleDefinitionId"]).toContain("db58b8e5-c6ad-4a2a-8342-4190687cbf4a");
    const [fed] = of("azure-native:managedidentity:FederatedIdentityCredential");
    expect(fed).toMatchObject({
      subject: "system:serviceaccount:iac-s3proxy:s3proxy",
      audiences: ["api://AzureADTokenExchange"],
      issuer: "https://oidc.example/issuer/",
    });
  });

  it("locks the account for medium and large, not small", async () => {
    await provisionAzure("azure-small", "small", {}, defaults);
    const locks = (scopeMatch: string) =>
      of("azure-native:authorization:ManagementLockByScope").filter((l) =>
        String(l["scope"]).includes(scopeMatch),
      );
    expect(locks("account-id")).toHaveLength(0);
    resources.length = 0;
    await setAzureMocks(resources);
    await provisionAzure("azure-medium", "medium", {}, defaults);
    expect(locks("account-id")).toHaveLength(1);
  });
});

describe("S3Proxy gateway", () => {
  it("registers a namespace, restricted Deployment, ClusterIP Service on 443 and NetworkPolicy", async () => {
    await provisionAzure("azure-medium", "medium", {}, defaults);
    const [ns] = of("kubernetes:core/v1:Namespace");
    expect(ns!["metadata"].name).toBe("iac-s3proxy");
    expect(ns!["metadata"].labels["pod-security.kubernetes.io/enforce"]).toBe("restricted");
    const [d] = of("kubernetes:apps/v1:Deployment");
    expect(d!["spec"].replicas).toBe(2);
    const pod = d!["spec"].template.spec;
    const c = pod.containers[0];
    expect(c.image).toBe(S3PROXY_IMAGE);
    expect(pod.initContainers[0].image).toBe(OPENSSL_IMAGE);
    expect(c.securityContext).toMatchObject({
      allowPrivilegeEscalation: false,
      readOnlyRootFilesystem: true,
      runAsNonRoot: true,
      capabilities: { drop: ["ALL"] },
    });
    expect(pod.securityContext.seccompProfile.type).toBe("RuntimeDefault");
    expect(c.resources.requests.cpu).toBeDefined();
    expect(c.resources.requests.memory).toBeDefined();
    expect(d!["spec"].template.metadata.labels["azure.workload.identity/use"]).toBe("true");
    const env = Object.fromEntries(c.env.map((e: In) => [e.name, e.value]));
    expect(env["S3PROXY_AUTHORIZATION"]).toBe("aws-v4");
    expect(env["JCLOUDS_PROVIDER"]).toBe("azureblob");
    expect(env["S3PROXY_JAVA_OPTS"]).toBe("-Ds3proxy.azureblob.auth=default");
    expect(env["JCLOUDS_IDENTITY"]).toBe("");
    expect(env["S3PROXY_SECURE_ENDPOINT"]).toBe("https://0.0.0.0:8443");
    const [svc] = of("kubernetes:core/v1:Service");
    expect(svc!["spec"].type).toBe("ClusterIP");
    expect(svc!["spec"].ports[0]).toMatchObject({ port: 443, targetPort: "https" });
    const [sa] = of("kubernetes:core/v1:ServiceAccount");
    expect(sa!["metadata"].annotations["azure.workload.identity/client-id"]).toBe(
      "33333333-3333-3333-3333-333333333333",
    );
    expect(of("kubernetes:networking.k8s.io/v1:NetworkPolicy")).toHaveLength(1);
  });

  it("uses one replica on small", async () => {
    await provisionAzure("azure-small", "small", {}, defaults);
    expect(of("kubernetes:apps/v1:Deployment")[0]!["spec"].replicas).toBe(1);
  });

  it("issues the server cert from an IaC CA that names the in-cluster DNS", async () => {
    await provisionAzure("azure-small", "small", {}, defaults);
    const [csr] = of("tls:index/certRequest:CertRequest");
    expect(csr!["dnsNames"]).toContain("s3proxy.iac-s3proxy.svc.cluster.local");
    const [ca] = of("tls:index/selfSignedCert:SelfSignedCert");
    expect(ca).toMatchObject({ isCaCertificate: true });
    expect(of("tls:index/locallySignedCert:LocallySignedCert")).toHaveLength(1);
    // The CA key is never written into a Secret.
    const secrets = of("kubernetes:core/v1:Secret");
    for (const s of secrets) expect(JSON.stringify(s)).not.toContain("ca-key");
  });

  it("returns an HTTPS, path-style ObjectStoreResult with secret credentials", async () => {
    const res = await provisionAzure("azure-small", "small", {}, defaults);
    const os = res.objectStore;
    expect(await val(os.endpoint)).toBe("https://s3proxy.iac-s3proxy.svc.cluster.local");
    expect(await val(os.bucket)).toBe("azure-small-snapshots");
    expect(await val(os.region)).toBe("eastus2");
    expect(os.pathStyle).toBe(true);
    expect(await isSecret(os.credentials)).toBe(true);
    const creds = await val(os.credentials);
    expect(Object.keys(creds).sort()).toEqual(["accessKey", "secretKey"]);
    expect(creds["accessKey"]).toHaveLength(21);
  });

  it("passes every mandatory policy (no-kubeclaw-components, bucket-private-azure, ...)", async () => {
    await provisionAzure("azure-medium", "medium", {}, defaults);
    expect(violations(resources)).toEqual([]);
  });

  it("exposes the CA bundle for the kubeclaw-objectstore-ca ConfigMap", async () => {
    const { createAzureProvider: make } = await import("../src/providers/azure/index.js");
    const spec = buildClusterSpec("azure-small", azureStackConfig("small"));
    const provider = make(azureOptions({ objectStore: undefined }));
    expect(provider.s3proxy()).toBeUndefined();
    const res = provider.provision(spec);
    await val(res.clusterName);
    const ca = await val(provider.s3proxy()!.caBundlePem);
    expect(ca).toContain("BEGIN CERTIFICATE");
    const gw = provider.s3proxy()!;
    await Promise.all(
      [gw.deployment, gw.service, gw.blob.lifecycle, gw.blob.identity, gw.blob.container].map(
        (r) => new Promise((ok) => r.urn.apply(ok)),
      ),
    );
    await pulumi.runtime.disconnect();
  });
});

describe("account-key fallback", () => {
  it("turns shared-key on and gives S3Proxy the account name and key", async () => {
    await provisionAzure(
      "azure-small",
      "small",
      {},
      { ...defaults, s3proxy: { authMode: "account-key" } },
    );
    const [a] = of(ACCOUNT);
    expect(a!["allowSharedKeyAccess"]).toBe(true);
    const [d] = of("kubernetes:apps/v1:Deployment");
    const c = d!["spec"].template.spec.containers[0];
    const env = Object.fromEntries(c.env.map((e: In) => [e.name, e]));
    expect(env["S3PROXY_JAVA_OPTS"].value).toBe("-Ds3proxy.azureblob.auth=key");
    expect(env["JCLOUDS_CREDENTIAL"].valueFrom.secretKeyRef.key).toBe("JCLOUDS_CREDENTIAL");
    expect(d!["spec"].template.metadata.labels["azure.workload.identity/use"]).toBeUndefined();
    expect(violations(resources)).toEqual([]);
  });
});

describe("validation (last: a throwing provision leaves partial registrations)", () => {
  it("rejects an out-of-range retentionDays", async () => {
    await expect(
      provisionAzure("azure-small", "small", {}, { ...defaults, s3proxy: { retentionDays: 400 } }),
    ).rejects.toThrow(/retentionDays/);
  });
});
