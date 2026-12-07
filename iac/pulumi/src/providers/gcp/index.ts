import type { CloudProvider } from "../../types.js";

/** Stub. Real implementation lands in Wave 3. */
export const gcpProvider: CloudProvider = {
  id: "gcp",
  machineType() {
    throw new Error("GCP machine types are not implemented in W1");
  },
  provision() {
    throw new Error("GCP provider is not implemented in W1");
  },
};
