# Testing

All tests run offline with Vitest. No cloud credentials, no network.

```sh
npm test            # test/ and policy/ suites
npm run policy:test # policy pack only
npm run check       # typecheck + lint + test + policy:test
```

## Mock helpers

`test/helpers/mocks.ts`

- `runProgram(config, opts?)` installs Pulumi mocks, sets the `kubeclaw:cluster` stack config, and imports `src/index.ts`. It returns `{ resources, outputs }`: every registered resource (`type`, `name`, `inputs`) and the resolved stack exports.
- Providers are stubbed by default (`stubProvider(cloud)` registers no cloud resources). Pass `opts.providers` to swap in the real provider under test.
- `opts.stack` sets the stack name.

`test/helpers/assertions.ts`

- `findResources(resources, type)` returns resources of one Pulumi type token.
- `expectNoResourceMatching(resources, predicate)` fails and lists any match.

## Writing a provider test

Provider tests live next to the provider code in the wave that implements it. Pass the real provider so its resources are recorded:

```ts
import { expect, it } from "vitest";
import { gcpProvider } from "../src/providers/gcp/index.js";
import { findResources } from "./helpers/assertions.js";
import { runProgram } from "./helpers/mocks.js";

it("creates one GKE cluster with Dataplane V2", async () => {
  const { resources } = await runProgram(
    { cloud: "gcp", size: "small", region: "us-central1", gcp: { project: "p" } },
    { providers: { gcp: gcpProvider } },
  );
  const [cluster] = findResources(resources, "gcp:container/cluster:Cluster");
  expect(cluster?.inputs.datapathProvider).toBe("ADVANCED_DATAPATH");
});
```

Mock `call` returns its inputs and `newResource` returns `<name>-id`, so IDs are deterministic. Add per-type outputs in `mocks.ts` when a test needs them.

## Policy pack

- Unit level (no credentials): `policy/testing.ts` and the `*.test.ts` files under `policy/` run each policy against synthetic resources via `npm run policy:test`.
- `pulumi preview --policy-pack policy` against a real program needs a backend and provider plugins. Locally, use `PULUMI_BACKEND_URL=file://$PWD/.state` with `PULUMI_CONFIG_PASSPHRASE=""`, but cloud providers still try to configure credentials, so prefer the unit level. In CI, run the preview with a preview-only (read) identity: GCP `roles/viewer` via Workload Identity Federation, AWS a read-only role via OIDC. Never run `pulumi up` there.

## Offline preview with the policy pack

`npm run preview:offline -- <small|medium|large>` builds the program and policy pack, then runs `pulumi preview`
for the matching `Pulumi.gcp-<size>.yaml.example` against a temp file backend with passphrase secrets and a fake
GCP token. No cloud calls, no `up`. Expect "43 to create" and no policy diagnostics.
