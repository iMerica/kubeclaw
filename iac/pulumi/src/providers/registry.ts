/**
 * Provider registry.
 *
 * To add a cloud:
 *   1. Create `providers/<cloud>/index.ts` exporting a `CloudProvider`.
 *   2. Add the id to `CloudId` in `types.ts` (if new) and ONE line to `PROVIDERS` below.
 * Nothing else in core (config, index, baseline) needs to change.
 *
 * `local` (kind, tests only) is exposed solely when `cloud: local` is configured.
 */
import type { AwsConfig, AzureConfig, GcpConfig, LocalConfig } from "../config.js";
import type { CloudId, CloudProvider } from "../types.js";
import { awsOptionsFromConfig, awsProvider, createAwsProvider } from "./aws/index.js";
import { azureOptionsFromConfig, azureProvider, createAzureProvider } from "./azure/index.js";
import { createGcpProvider, gcpOptionsFromConfig, gcpProvider } from "./gcp/index.js";
import { createLocalProvider } from "./local/index.js";

const PROVIDERS: Partial<Record<CloudId, CloudProvider>> = {
  gcp: gcpProvider,
  aws: awsProvider,
  azure: azureProvider,
};

export function getProvider(
  cloud: CloudId,
  local?: LocalConfig,
  gcp?: GcpConfig,
  aws?: AwsConfig,
  azure?: AzureConfig,
): CloudProvider {
  if (cloud === "local") {
    if (!local) throw new Error("Cloud 'local' needs the `local` config block (kind kubeconfig)");
    return createLocalProvider(local);
  }
  if (cloud === "gcp" && gcp) return createGcpProvider(gcpOptionsFromConfig(gcp));
  if (cloud === "azure" && azure) return createAzureProvider(azureOptionsFromConfig(azure));
  if (cloud === "aws" && aws) return createAwsProvider(awsOptionsFromConfig(aws));
  const p = PROVIDERS[cloud];
  if (!p) throw new Error(`No provider registered for cloud '${cloud}'`);
  return p;
}
