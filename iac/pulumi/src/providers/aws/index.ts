import type { CloudProvider } from "../../types.js";

/** Stub. Real implementation lands in Wave 4. */
export const awsProvider: CloudProvider = {
  id: "aws",
  machineType() {
    throw new Error("AWS machine types are not implemented in W1");
  },
  provision() {
    throw new Error("AWS provider is not implemented in W1");
  },
};
