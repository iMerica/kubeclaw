import { awsMachineType } from "./machines.js";
import type { CloudProvider } from "../../types.js";

/** Stub. Real implementation lands in Wave 4. */
export const awsProvider: CloudProvider = {
  id: "aws",
  machineType(pool) {
    return awsMachineType(pool.vcpu, pool.memoryGiB);
  },
  provision() {
    throw new Error("AWS provider is not implemented in W1");
  },
};
