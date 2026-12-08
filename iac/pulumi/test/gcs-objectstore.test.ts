import * as pulumi from "@pulumi/pulumi";
import { beforeAll, describe, expect, it } from "vitest";
import type { RecordedResource } from "./helpers/mocks.js";
import { findResources } from "./helpers/assertions.js";
import { buildClusterSpec } from "../src/spec.js";
import type { StackConfig } from "../src/config.js";
import type { ObjectStoreResult } from "../src/types.js";

const BUCKET = "gcp:storage/bucket:Bucket";
const IAM_MEMBER = "gcp:storage/bucketIAMMember:BucketIAMMember";
const HMAC = "gcp:storage/hmacKey:HmacKey";
const resources: RecordedResource[] = [];
let mod: typeof import("../src/providers/gcp/index.js");

beforeAll(async () => {
  await pulumi.runtime.setMocks(
    {
      newResource(args) {
        resources.push({ type: args.type, name: args.name, inputs: args.inputs });
        const state: Record<string, unknown> = { ...args.inputs, email: "sa@proj.iam" };
        if (args.type === HMAC) {
          state["accessId"] = "GOOGACCESSID";
          state["secret"] = "hmac-secret-value";
        }
        return { id: `${args.name}-id`, state };
      },
      call: (args) => args.inputs,
    },
    "kubeclaw-cluster",
    "test",
    false,
  );
  mod = await import("../src/providers/gcp/index.js");
});

const cfg = {
  cloud: "gcp",
  size: "small",
  region: "us-central1",
  k8sVersion: "1.37",
  workerSpot: false,
  tags: {},
  gcp: { project: "proj" },
} as StackConfig;

function build(stack: string, options = {}) {
  const spec = buildClusterSpec(stack, cfg);
  const store = mod.provisionGcsObjectStore(spec, { project: "proj", objectStore: options });
  return store;
}

const isSecret = (o: pulumi.Output<unknown>) =>
  (o as unknown as { isSecret: Promise<boolean> }).isSecret;
const val = <T>(o: pulumi.Output<T>) => new Promise<T>((r) => o.apply(r));
const inputs = (type: string, stack: string) =>
  findResources(resources, type).find((r) => r.name.startsWith(`${stack}-objstore-`))!
    .inputs as Record<string, unknown>;

describe("GCS object store", () => {
  it("bucket is private, versioned, regional with lifecycle rules", async () => {
    const s = build("os-a");
    await val(s.hmacKey.id);
    const b = inputs(BUCKET, "os-a");
    expect(b["uniformBucketLevelAccess"]).toBe(true);
    expect(b["publicAccessPrevention"]).toBe("enforced");
    expect(b["versioning"]).toEqual({ enabled: true });
    expect(b["location"]).toBe("us-central1");
    const rules = b["lifecycleRules"] as unknown as Array<{
      action: { type: string };
      condition: Record<string, unknown>;
    }>;
    expect(
      rules.find((r) => r.condition["withState"] === "ARCHIVED")?.condition[
        "daysSinceNoncurrentTime"
      ],
    ).toBe(30);
    expect(rules.some((r) => r.condition["withState"] === "LIVE")).toBe(false);
    expect(
      rules.find((r) => r.action.type === "AbortIncompleteMultipartUpload")?.condition["age"],
    ).toBe(1);
    expect(b["forceDestroy"]).toBe(true);
    expect(rules.some((r) => r.action.type === "AbortIncompleteMultipartUpload")).toBe(true);
  });

  it("lifecycle is configurable and validated", async () => {
    const s = build("os-b", { noncurrentRetentionDays: 10, retentionDays: 14 });
    await val(s.hmacKey.id);
    const rules = inputs(BUCKET, "os-b")["lifecycleRules"] as Array<{
      condition: Record<string, unknown>;
    }>;
    expect(rules[0]!.condition["daysSinceNoncurrentTime"]).toBe(10);
    expect(rules.find((r) => r.condition["withState"] === "LIVE")?.condition["age"]).toBe(14);
    expect(() => build("os-c", { retentionDays: 91 })).toThrow(/1\.\.90/);
  });

  it("forceDestroy defaults false for medium/large, true for small, overridable", async () => {
    for (const [size, stack, want] of [
      ["small", "os-s", true],
      ["medium", "os-m", false],
      ["large", "os-l", false],
    ] as const) {
      const spec = buildClusterSpec(stack, { ...cfg, size } as StackConfig);
      const s = mod.provisionGcsObjectStore(spec, { project: "proj", objectStore: {} });
      await val(s.hmacKey.id);
      expect(inputs(BUCKET, stack)["forceDestroy"]).toBe(want);
    }
    const spec = buildClusterSpec("os-o", { ...cfg, size: "medium" } as StackConfig);
    const s = mod.provisionGcsObjectStore(spec, {
      project: "proj",
      objectStore: { forceDestroy: true },
    });
    await val(s.hmacKey.id);
    expect(inputs(BUCKET, "os-o")["forceDestroy"]).toBe(true);
  });

  it("IAM is bucket-scoped objectAdmin for the dedicated SA, with no project-level or public grant", async () => {
    const s = build("os-d");
    await val(s.hmacKey.id);
    await val(s.bucketAccess.id);
    const m = inputs(IAM_MEMBER, "os-d");
    expect(m["role"]).toBe("roles/storage.objectAdmin");
    expect(m["bucket"]).toBe("proj-os-d-snapshots");
    expect(m["member"]).toBe("serviceAccount:sa@proj.iam");
    expect(
      resources.filter(
        (r) => r.name.startsWith("os-d-objstore-") && r.type.startsWith("gcp:projects/"),
      ),
    ).toEqual([]);
  });

  it("endpoint, path-style and region", async () => {
    const r = build("os-e").result;
    expect(await val(r.endpoint)).toBe("https://storage.googleapis.com");
    expect(r.pathStyle).toBe(true);
    expect(await val(r.region)).toBe("us-central1");
  });

  it("HMAC credentials are secret outputs", async () => {
    const r: ObjectStoreResult = build("os-f").result;
    expect(await isSecret(r.credentials)).toBe(true);
    expect(await val(r.credentials)).toEqual({
      accessKey: "GOOGACCESSID",
      secretKey: "hmac-secret-value",
    });
    // Plain outputs must not be secret-bearing carriers of the key.
    expect(await isSecret(r.endpoint)).toBe(false);
    expect(await isSecret(r.bucket)).toBe(false);
  });
});
