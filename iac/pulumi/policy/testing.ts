/**
 * Test harness: runs a policy against fake resources without the Pulumi engine.
 * Returns the violation messages in report order.
 */
import type { ResourceValidationPolicy, StackValidationPolicy } from "@pulumi/policy";

export interface FakeResource {
  type: string;
  name?: string;
  props: Record<string, unknown>;
}

type AnyFn = (...args: never[]) => unknown;

function toArray<T>(v: T | T[] | undefined): T[] {
  return v === undefined ? [] : Array.isArray(v) ? v : [v];
}

export function runResourcePolicy(
  policy: ResourceValidationPolicy,
  resources: FakeResource[],
): string[] {
  const out: string[] = [];
  const report = (m: string | { message: string }) =>
    out.push(typeof m === "string" ? m : m.message);
  for (const r of resources) {
    const args = {
      type: r.type,
      name: r.name ?? "r",
      props: r.props,
      urn: `urn:${r.type}::${r.name ?? "r"}`,
    };
    for (const fn of toArray(policy.validateResource)) {
      (fn as unknown as (...a: unknown[]) => unknown)(args, report);
    }
  }
  return out;
}

export function runStackPolicy(policy: StackValidationPolicy, resources: FakeResource[]): string[] {
  const out: string[] = [];
  const report = (m: string | { message: string }) =>
    out.push(typeof m === "string" ? m : m.message);
  const args = {
    resources: resources.map((r) => ({
      type: r.type,
      name: r.name ?? "r",
      props: r.props,
      urn: `urn:${r.type}::${r.name ?? "r"}`,
    })),
  };
  (policy.validateStack as unknown as AnyFn as (...a: unknown[]) => unknown)(args, report);
  return out;
}
