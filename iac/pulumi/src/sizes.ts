import type { NodePoolSpec, SizeName } from "./types.js";

/** Stub until Phase 1.3 defines the size profiles (OVERVIEW section 7). */
export function poolsForSize(size: SizeName, opts: { workerSpot: boolean }): NodePoolSpec[] {
  throw new Error(
    `size profile '${size}' (workerSpot=${opts.workerSpot}) is not implemented in W1 (Phase 1.3)`,
  );
}
