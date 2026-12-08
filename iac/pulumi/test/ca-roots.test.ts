import { X509Certificate } from "node:crypto";
import { describe, expect, it } from "vitest";
import { GCS_CA_ROOTS_PEM } from "../src/providers/gcp/ca-roots.js";
import { S3_CA_ROOTS_PEM } from "../src/providers/aws/ca-roots.js";
import { GCS_CA_DEFAULT } from "../src/providers/gcp/index.js";
import { S3_CA_DEFAULT } from "../src/providers/aws/index.js";

function certs(bundle: string): X509Certificate[] {
  const blocks =
    bundle.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
  return blocks.map((b) => new X509Certificate(b));
}

const fp = (c: X509Certificate) => c.fingerprint256.replaceAll(":", "").toLowerCase();

describe("default object-store CA bundles", () => {
  it("GCS default is the GTS Root R1-R4 bundle with published fingerprints", () => {
    expect(GCS_CA_DEFAULT).toBe(GCS_CA_ROOTS_PEM);
    expect(GCS_CA_DEFAULT).not.toMatch(/TODO|placeholder/i);
    const cs = certs(GCS_CA_DEFAULT);
    expect(cs.map((c) => /CN=(GTS Root R\d)/.exec(c.subject)?.[1])).toEqual([
      "GTS Root R1",
      "GTS Root R2",
      "GTS Root R3",
      "GTS Root R4",
    ]);
    expect(cs.map(fp)).toEqual([
      "d947432abde7b7fa90fc2e6b59101b1280e0e1c7e4e40fa3c6887fff57a7f4cf",
      "8d25cd97229dbf70356bda4eb3cc734031e24cf00fafcfd32dc76eb5841c7ea8",
      "34d8a73ee208d9bcdb0d956520934b4e40e69482596e8b6f73c8426b010a6f48",
      "349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d",
    ]);
  });

  it("S3 default is the Amazon Root CA 1-4 + Starfield G2 bundle with expected fingerprints", () => {
    expect(S3_CA_DEFAULT).toBe(S3_CA_ROOTS_PEM);
    expect(S3_CA_DEFAULT).not.toMatch(/TODO|placeholder/i);
    const cs = certs(S3_CA_DEFAULT);
    expect(cs).toHaveLength(5);
    expect(cs.map(fp)).toEqual([
      "8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e",
      "1ba5b2aa8c65401a82960118f80bec4f62304d83cec4713a19c39c011ea46db4",
      "18ce6cfe7bf14e60b2e347b8dfe868cb31d02ebb3ada271569f50343b46db3a4",
      "e35d28419ed02025cfa69038cd623962458da5c695fbdea3c22b0bfb25897092",
      "568d6905a2c88708a4b3025190edcfedb1974a606a13c6e5290fcb2ae63edab5",
    ]);
    for (const c of cs) expect(new Date(c.validTo).getTime()).toBeGreaterThan(Date.now());
  });
});
