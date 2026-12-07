import { gcpMachineType } from "./machines.js";
import type { CloudProvider } from "../../types.js";

/** Stub. Real implementation lands in Wave 3. */
export const gcpProvider: CloudProvider = {
  id: "gcp",
  machineType(pool) {
    return gcpMachineType(pool.vcpu, pool.memoryGiB);
  },
  provision() {
    throw new Error("GCP provider is not implemented in W1");
  },
};
