import { expect } from "vitest";
import type { RecordedResource } from "./mocks.js";

/** All resources whose Pulumi type token equals `type`. */
export function findResources(resources: RecordedResource[], type: string): RecordedResource[] {
  return resources.filter((r) => r.type === type);
}

/** Fails if any resource matches the predicate. */
export function expectNoResourceMatching(
  resources: RecordedResource[],
  predicate: (r: RecordedResource) => boolean,
): void {
  const hits = resources.filter(predicate).map((r) => `${r.type}::${r.name}`);
  expect(hits, `unexpected resources: ${hits.join(", ")}`).toEqual([]);
}
