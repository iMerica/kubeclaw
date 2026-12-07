/**
 * Provider registry.
 *
 * To add a cloud (for example Azure in Wave 6):
 *   1. Create `providers/<cloud>/index.ts` exporting a `CloudProvider`.
 *   2. Add the id to `CloudId` in `types.ts` (if new) and ONE line to `PROVIDERS` below.
 * Nothing else in core (config, index, baseline) needs to change.
 */
import type { CloudId, CloudProvider } from "../types.js";
import { awsProvider } from "./aws/index.js";
import { gcpProvider } from "./gcp/index.js";

const PROVIDERS: Partial<Record<CloudId, CloudProvider>> = {
  gcp: gcpProvider,
  aws: awsProvider,
};

export function getProvider(cloud: CloudId): CloudProvider {
  if (cloud === "azure") {
    throw new Error("Cloud 'azure' is planned for Wave 6 and is not supported yet");
  }
  const p = PROVIDERS[cloud];
  if (!p) throw new Error(`No provider registered for cloud '${cloud}'`);
  return p;
}
