# W1-P10: Public Abstraction Leak Review & `kubeclaw.ai/v1alpha1` Contract Freeze

- **Phase**: `W1-P10` (Wave 1 Critical Architecture & Security Gate)
- **Date**: `2026-11-22`
- **Verdict**: **PASS — `kubeclaw.ai/v1alpha1` CONTRACT FROZEN**
- **Repository Baseline / Drift**: Roadmap baseline `3a6e417106b83ae4861f093bfdab6f9acd1203b7`; audited against `HEAD` `93f4fc198c9100e82e26489d4aac651831e68470` plus Wave 1 (`W1-P01`..`W1-P09`, all `complete`) working-tree outputs.
- **Governing Contracts**: `docs/roadmap/OVERVIEW.md`, `docs/roadmap/evidence/W0-P12-architecture-gate.md` (`C-01`..`C-03`), `docs/roadmap/evidence/W1-P01-api.md`.

---

## 1. Automated Backend-Term Leak Scan

### 1.1 Mandatory 26-Term Scan

```sh
grep -rnEi '\b(Actor|ActorTemplate|WorkerPool|SandboxConfig|CSIDriverConfig|RuntimeClass|EgressPolicy|Agentgateway|AgentRouter|kagent|sbx|durableDir|gVisor|runsc|LiteLLM|Blocky|Cilium|CDP|no-sandbox|virtiofs|PVC|StorageClass|SnapshotFidelity|replaceHeaders|ate-secret|k8s-credential-provider)\b' \
  api/v1alpha1/doc.go api/v1alpha1/groupversion_info.go api/v1alpha1/*_types.go config/crd/ examples/
```

**Observed Output**:
```text
api/v1alpha1/doc.go:4:// Backend implementation primitives (Docker/sbx, Agent Substrate, gVisor,
api/v1alpha1/doc.go:5:// Kubernetes RuntimeClass, CNI policy objects, model gateway CRDs) MUST NOT
```

### 1.2 Extended Substring Scan (42 Terms, Including DeepCopy & Legacy Chart Terms)

Scanned across `api/v1alpha1/doc.go`, `api/v1alpha1/groupversion_info.go`, `api/v1alpha1/*_types.go`, `api/v1alpha1/zz_generated.deepcopy.go`, `config/crd/**`, and `examples/**` for the 26 mandatory terms plus `Docker`, `Substrate`, `atenet`, `ateworker`, `Harness`, `StatefulSet`, `Tailscale`, `ClickStack`, `SkillStack`, `Envoy`, `Helm`, and `rustfs` without word-boundary restrictions.

**Result**:
- **Public Go types, struct fields, JSON/YAML tags, kubebuilder markers, enums**: **0 matches**
- **`api/v1alpha1/zz_generated.deepcopy.go`**: **0 matches**
- **`config/crd/bases/kubeclaw.ai_openclaws.yaml`**: **0 matches**
- **`examples/openclaw.local.yaml` & `examples/openclaw.production.yaml`**: **0 matches**
- **`api/v1alpha1/doc.go:4-5`**: Negative architectural prohibition comment only (`MUST NOT appear in this package`); not emitted into CRD OpenAPI schema and not a contract leak.

---

## 2. Field-by-Field Public API Audit (`kubeclaw.ai/v1alpha1`)

### 2.1 Top-Level Resource & Group Metadata

| File / Type | Field / Symbol | Type / Enum / Default | Classification | Audit Verdict |
|---|---|---|---|---|
| `groupversion_info.go` | `GroupName` / `Version` / `OpenClawKind` / `OpenClawPlural` | `kubeclaw.ai` / `v1alpha1` / `OpenClaw` / `openclaws` | Portable intent contract | **PASS** — sole public group, zero legacy Helm shims |
| `openclaw_types.go` (`OpenClaw`) | `TypeMeta`, `ObjectMeta`, `spec` (req), `status` (opt) | K8s-style envelope (`shortName=oc`, `scope=Namespaced`, `subresource=status`) | Portable intent contract | **PASS** — print columns reference only `.spec.runtime.target`, `.spec.model.model`, `Ready`, `Age` |
| `openclaw_types.go` (`OpenClawList`) | `TypeMeta`, `ListMeta`, `items` | `[]OpenClaw` | Portable intent contract | **PASS** |
| `openclaw_types.go` (`OpenClawSpec`) | `runtime`, `model`, `isolation`, `persistence`, `network`, `credentials`, `tools`, `scale` | 8 intent-only domain blocks | Portable intent contract | **PASS** — exact match to `OVERVIEW.md` contract |

### 2.2 Runtime, Isolation, and Scale (`api/v1alpha1/runtime_types.go`)

| Struct / Type | Field / Enum | Type / Validation / Default | Classification | Audit Verdict |
|---|---|---|---|---|
| `RuntimeSpec` | `target` | `RuntimeTarget` (`local` \| `kubernetes`, default `local`) | Portable intent | **PASS** — environment placement only, no runtime machinery |
| `IsolationSpec` | `level` | `IsolationLevel` (`sandboxed` \| `strict`, default `sandboxed`) | Portable intent (fail-closed) | **PASS** — no `unsandboxed`/`privileged` value; no `RuntimeClass`/`gVisor`/`sbx` |
| `ScaleSpec` | `minReady` | `*int32` (`>= 0`, tri-state pointer) | Portable intent | **PASS** |
| `ScaleSpec` | `maxSessions` | `*int32` (`>= 1`, tri-state pointer) | Portable intent | **PASS** |
| `ScaleSpec` | `idleSuspend` | `*bool` (default `false`, tri-state pointer) | Portable intent | **PASS** — explicit opt-in; incompatible with `minReady >= 1` |
| `CapabilityError` / `ValidateRuntimeSpec` | `UnsupportedTarget`, `UnsupportedIsolation`, `InvalidScale`, `IncompatibleCombination` | Backend-neutral capability error taxonomy | Portable contract helper | **PASS** — zero backend terminology |

### 2.3 Network Policy (`api/v1alpha1/network_types.go`)

| Struct | Field | Type / Validation / Default | Classification | Audit Verdict |
|---|---|---|---|---|
| `NetworkSpec` | `default` | `string` (enum: `deny`, default `deny`) | Portable intent (fail-closed) | **PASS** — default-deny invariant enforced at CRD + validator |
| `NetworkSpec` | `allow` | `[]NetworkAllowRule` | Portable intent | **PASS** |
| `NetworkAllowRule` | `host` | `string` (req, minLen 1; RFC 1123 or leftmost `*.domain.tld`) | Portable intent | **PASS** — C-01 enforced |
| `NetworkAllowRule` | `port` | `*int32` (1..65535; default 443/https, 80/http; req for `tls`) | Portable intent | **PASS** |
| `NetworkAllowRule` | `protocol` | `string` (`https` \| `http` \| `tls`, default `https`) | Portable intent | **PASS** |
| `NetworkSpec` | `extensions` | `*NetworkExtensions` | **Explicit non-portable / capability-gated advanced block** | **PASS (designated boundary)** — fails closed with `ErrCapability` on `kubernetes` & `portable` targets |
| `NetworkExtensions` | `deny` | `[]NetworkDenyRule` (`host`, `port`, `protocol`) | **Explicit non-portable extension** | **PASS (designated boundary)** — backend-neutral vocabulary; fail-closed |
| `NetworkExtensions` | `httpConstraints` | `[]NetworkHTTPConstraint` (`host`, `methods`, `paths`) | **Explicit non-portable extension** | **PASS (designated boundary)** — backend-neutral vocabulary; fail-closed |
| `NetworkExtensions` | `cidrs` | `[]string` (CIDR blocks) | **Explicit non-portable extension** | **PASS (designated boundary)** — backend-neutral vocabulary; fail-closed |
| `NetworkExtensions` | `allowWebSocketOnHTTP` | `bool` | **Explicit non-portable extension** | **PASS (designated boundary)** — backend-neutral vocabulary; fail-closed |

### 2.4 Credential Intent (`api/v1alpha1/credential_types.go`)

| Struct | Field | Type / Validation / Default | Classification | Audit Verdict |
|---|---|---|---|---|
| `CredentialSpec` | `source` | `CredentialSource` (req) | Portable intent | **PASS** — zero plaintext secret value fields |
| `CredentialSpec` | `expose` | `CredentialExposeMode` (`mediated` \| `gateway` \| `env`, default `mediated`) | Portable intent (`env` unsafe-gated) | **PASS** — `mediated` default; `env` gated by C-03 |
| `CredentialSpec` | `env` | `string` (POSIX env var; forbidden for `gateway`) | Portable intent | **PASS** — placeholder in `mediated`, direct var only in opted-in `env` |
| `CredentialSpec` | `hosts` | `[]string` (required for `mediated`; must be covered by `http`/`https` allow rule) | Portable intent | **PASS** — refuses implicit egress widening |
| `CredentialSpec` | `inject` | `*CredentialInjection` (required for `mediated`) | Portable intent | **PASS** |
| `CredentialSpec` | `unsafeAllowEnv` | `bool` (default `false`) | **Explicit unsafe opt-in boundary (C-03)** | **PASS (designated boundary)** — required for `expose: env`, rejected under `isolation.level: strict`, marks `IncompatibleWithMemorySnapshot=true`, sets `CredentialsMediated=False` |
| `CredentialSource` | `secretRef` | `*SecretKeyRef` (`name`, `key`, minLen 1) | Portable intent | **PASS** — abstract reference, no K8s Secret/provider CRD types |
| `CredentialSource` | `provider` | `string` (`default` \| `env` \| `vault` \| `aws` \| `gcp` \| `1password`, default `default`) | Portable intent | **PASS** — abstract secret store selector |
| `CredentialInjection` | `location` | `string` (enum: `header`, default `header`) | Portable intent | **PASS** — only portable injection location permitted |
| `CredentialInjection` | `header` | `string` (req, minLen 1, RFC 7230 tchar validated) | Portable intent | **PASS** — C-01 enforced |
| `CredentialInjection` | `prefix` | `string` (optional printable ASCII prefix, e.g. `"Bearer "`) | Portable intent | **PASS** — control/non-ASCII bytes rejected |

### 2.5 Model Governance (`api/v1alpha1/model_types.go`)

| Struct | Field | Type / Validation / Default | Classification | Audit Verdict |
|---|---|---|---|---|
| `ModelSpec` | `provider` | `ModelProvider` (`anthropic` \| `openai` \| `gemini` \| `vertex` \| `custom`) | Portable intent | **PASS** — gateway-neutral |
| `ModelSpec` | `model` | `string` | Portable intent | **PASS** |
| `ModelSpec` | `allowedModels` | `[]string` (must contain `model` when non-empty) | Portable intent | **PASS** |
| `ModelSpec` | `fallbacks` | `[]ModelFallback` (`provider`, `model`) | Portable intent | **PASS** |
| `ModelSpec` | `limits` | `*ModelLimits` (`requestsPerMinute >= 1`, `tokensPerMinute >= 1`) | Portable intent | **PASS** |
| `ModelSpec` | `gateway` | `*ModelGatewayPolicy` | Portable intent | **PASS** — no `Agentgateway`/`LiteLLM` leakage |
| `ModelSpec` | `baseURL` | `string` (`https://` only, `custom` provider only) | Portable intent | **PASS** — rejects `http://`, userinfo, query, fragment |
| `ModelGatewayPolicy` | `required` | `*bool` (default `true`, tri-state pointer) | Portable intent (fail-closed) | **PASS** |
| `ModelGatewayPolicy` | `unsafeAllowDirectEgress` | `bool` (default `false`) | **Explicit unsafe opt-in boundary (C-02)** | **PASS (designated boundary)** — explicit escape hatch for C-02 direct-provider egress block |

### 2.6 Persistence & Tools (`api/v1alpha1/storage_types.go`, `api/v1alpha1/tool_types.go`)

| Struct | Field | Type / Validation / Default | Classification | Audit Verdict |
|---|---|---|---|---|
| `PersistenceSpec` | `enabled` | `*bool` (default `true`, tri-state pointer) | Portable intent | **PASS** |
| `PersistenceSpec` | `size` | `string` (default `"20Gi"`, standard resource quantity format) | Portable intent | **PASS** — no `PVC`/`StorageClass`/`CSIDriverConfig`/`durableDir`/`virtiofs` |
| `PersistenceSpec` | `retention` | `RetentionPolicy` (`retain` \| `delete`, default `retain`) | Portable intent | **PASS** |
| `ToolsSpec` | `shell` | `*bool` (default `true`) | Portable intent | **PASS** |
| `ToolsSpec` | `browser` | `*bool` (default `true`) | Portable intent | **PASS** — no `CDP`/`no-sandbox`/sidecar details exposed |
| `ToolsSpec` | `git` | `*bool` (default `true`) | Portable intent | **PASS** |

### 2.7 Status & Diagnostics (`api/v1alpha1/status_types.go`)

| Struct | Field | Type / Enum | Classification | Audit Verdict |
|---|---|---|---|---|
| `OpenClawStatus` | `observedGeneration` | `int64` | Portable status | **PASS** |
| `OpenClawStatus` | `phase` | `OpenClawPhase` (`Pending` \| `Provisioning` \| `Ready` \| `Degraded` \| `Failed` \| `Suspended`) | Portable status | **PASS** |
| `OpenClawStatus` | `target` | `RuntimeTarget` (`local` \| `kubernetes`) | Portable status | **PASS** |
| `OpenClawStatus` | `durabilityTier` | `DurabilityTier` (`ExternalStorage` \| `SyncCheckpoint` \| `Ephemeral`) | Portable status | **PASS** — backend-neutral durability semantics |
| `OpenClawStatus` | `endpoint` | `string` | Portable status | **PASS** |
| `OpenClawStatus` | `conditions` | `[]metav1.Condition` (`listType=map`, `listMapKey=type`) | Portable status | **PASS** — canonical types in `internal/status` (`Ready`, `SandboxVerified`, `PolicyEnforced`, `CredentialsMediated`, `StorageReady`, `ModelGatewayReady`, `CapabilitiesSatisfied`) |
| `OpenClawStatus` | `diagnostics` | `*StatusDiagnostics` (`lastCapabilityError`, `warnings`) | **Explicit advanced diagnostics boundary** | **PASS** — no backend object names in normal status |

### 2.8 Summary of Explicit Non-Portable / Unsafe Opt-In Boundaries

Only **three** opt-in escape boundaries exist in `OpenClawSpec`, all explicitly named, default-off, and fail-closed:
1. **`spec.network.extensions`** (`deny`, `httpConstraints`, `cidrs`, `allowWebSocketOnHTTP`): Explicitly non-portable, capability-gated; fails closed (`ErrCapability`) on `kubernetes` and `portable` targets.
2. **`spec.credentials[*].unsafeAllowEnv`** (default `false`): Explicitly unsafe opt-in required for `expose: env`; rejected under `isolation.level: strict`; sets `IncompatibleWithMemorySnapshot: true`; surfaces `CredentialsMediated=False` (`UnsafeEnvCredentialsActive`) and `Phase: Degraded`.
3. **`spec.model.gateway.unsafeAllowDirectEgress`** (default `false`): Explicitly unsafe escape hatch overriding C-02 direct provider upstream egress rejection when gateway mediation is active.

---

## 3. Canonical Example Portability Verification

```sh
diff -u examples/openclaw.local.yaml examples/openclaw.production.yaml
```

```diff
--- examples/openclaw.local.yaml
+++ examples/openclaw.production.yaml
@@ -4,7 +4,7 @@
   name: personal
 spec:
   runtime:
-    target: local
+    target: kubernetes
   model:
     provider: anthropic
     model: claude-sonnet
```

- Exact **1-line diff** strictly on `spec.runtime.target` (`local` ↔ `kubernetes`).
- Zero leaked backend terms; both load cleanly through `internal/configfile` strict `KnownFields(true)` decoding, validate under all Wave 1 validators, and round-trip deterministically (`TestCanonicalExamplesLoadRoundTripAndSingleLineDiff` PASS).

---

## 4. Wave 0 Security Conditions Verification (`C-01`..`C-03`)

| Condition | Requirement (from `W0-P12`) | Verification Evidence | Status |
|---|---|---|---|
| **C-01** | Reject bare `*`, TLD-only wildcards (`*.com`), `**.domain`, IP/CIDR literals, invalid RFC 7230 HTTP headers/prefixes, and malformed secret/credential/env identifiers. | Enforced in `internal/policy/schema/network.go` (`validatePortableHost`, `validateRFC1123Label`) and `internal/credentials/validate.go` (`validateHostPattern`, `validateInjection`, `validateHeaderPrefix`, `validateSecretIdentifier`, `validateEnvVar`). Verified by `TestValidateAndNormalize_NegativeValidation_NT12_C01`, `TestValidateCredentials_RFC7230HeadersAndPrefixesC01`, `TestValidateCredentials_IdentifierAndSchemaValidationC01`, `TestNormalizeFailClosedErrorPropagation`, `TestInvalidFixturesRejected`. | **PASS** |
| **C-02** | Reject any `spec.network.allow` rule matching or wildcard-covering any active gateway model provider upstream (`api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`, `aiplatform.googleapis.com`, `*-aiplatform.googleapis.com`, custom `baseURL` host, and fallback providers) unless `spec.model.gateway.unsafeAllowDirectEgress: true`. | Enforced in `internal/model/model.go` (`ValidateModel`, `collectActiveUpstreams`, `allowHostCoversUpstream`, `allowHostCoversVertex`, `allowHostCoversConcreteHost`, triggered whenever `gateway.required` is true OR any `expose: gateway` credential exists). Verified by `TestValidateModelC02DirectProviderBypassRejected` (16 subtests including `aiplatform.googleapis.com`, `us-central1-aiplatform.googleapis.com`, `*.googleapis.com`, fallbacks, custom host) and `TestValidateModelUnsafeAllowDirectEgressEscapeHatch`. | **PASS** |
| **C-03** | Disable `expose: env` by default; require explicit `unsafeAllowEnv: true`; reject under `isolation.level: strict`; mark incompatible with memory snapshots; surface `CredentialsMediated=False` whenever active. | Enforced in `internal/credentials/validate.go` (`ValidateCredentials` lines 250–281: requires `UnsafeAllowEnv`, rejects `IsolationLevelStrict`, sets `IncompatibleWithMemorySnapshot: true`), propagated into `internal/intent/normalize.go` (`CredentialIntent.IncompatibleWithMemorySnapshot`), and surfaced in `internal/status/conditions.go` (`EvaluateCredentialsCondition` sets `CredentialsMediated=False`, reason `UnsafeEnvCredentialsActive`; `ComputePhase` transitions `Ready` -> `Degraded`). Verified by `TestNormalizeFailClosedErrorPropagation`, `TestC03UnsafeEnvCredentials`, and `TestInvalidFixturesRejected`. | **PASS** |

---

## 5. Formal `kubeclaw.ai/v1alpha1` CONTRACT FREEZE

**Effective immediately upon `W1-P10` acceptance, the `kubeclaw.ai/v1alpha1` public API contract is FROZEN for Waves 2–8 backend implementation.**

### Frozen Artifacts
- `api/v1alpha1/doc.go`
- `api/v1alpha1/groupversion_info.go`
- `api/v1alpha1/openclaw_types.go`
- `api/v1alpha1/runtime_types.go`
- `api/v1alpha1/network_types.go`
- `api/v1alpha1/credential_types.go`
- `api/v1alpha1/model_types.go`
- `api/v1alpha1/storage_types.go`
- `api/v1alpha1/tool_types.go`
- `api/v1alpha1/status_types.go`
- `api/v1alpha1/zz_generated.deepcopy.go`
- `config/crd/bases/kubeclaw.ai_openclaws.yaml`
- `examples/openclaw.local.yaml`
- `examples/openclaw.production.yaml`

### Binding Freeze Rules
1. **No Backend-Phase Mutation**: Waves 2–8 phases (`W2-*` through `W8-*`) **MUST NOT** add, rename, weaken, or mutate any type, field, enum, default, or validation marker in `api/v1alpha1/**` or `config/crd/bases/kubeclaw.ai_openclaws.yaml` without formally reopening `W1-P10` and re-running this abstraction-leak and security gate.
2. **No Silent Security Weakening**: Backend compilers and controllers MUST compile from the normalized intent (`internal/intent`) and fail closed with `ErrCapability` whenever a target cannot enforce requested semantics.
3. **No Implementation-Specific Escape Hatches**: Backend-only tuning knobs (Docker/sbx flags, Agent Substrate `ActorTemplate`/`WorkerPool`/`CSIDriverConfig`, gVisor `RuntimeClass`, `atenet-egress`, `agentgateway`, `k8s-credential-provider`) remain strictly internal to backend adapters and operator deployment configuration.

---

## 6. Verification & Residual Risks

### Verification Commands Executed
- `go test -count=1 ./...`: **PASS** (100% of packages green: `api/v1alpha1`, `cmd/kubeclaw`, `hack/spikes/policy-parity`, `internal/configfile`, `internal/credentials`, `internal/intent`, `internal/model`, `internal/policy/schema`, `internal/status`, `internal/storage`, `internal/tools`).
- `git diff --check`: **PASS** (exit 0, zero whitespace/conflict-marker issues).
- `diff -u examples/openclaw.local.yaml examples/openclaw.production.yaml`: **PASS** (exact 1-line diff on `spec.runtime.target`).
- Automated grep scans (26 mandatory terms + 42 extended terms): **PASS** (zero leaks in public types, CRD YAML, deepcopy, and examples).

### Non-Blocking Residual Risks / Downstream Follow-Ups
1. **`isolation.level: strict` vs `spec.model.gateway.unsafeAllowDirectEgress`**: `v1alpha1.IsolationLevelStrict` documents that strict isolation forbids unsafe opt-ins. While `internal/credentials` already rejects `expose: env` (`unsafeAllowEnv: true`) under `strict`, `internal/intent/normalize.go` does not yet pass `isolation` into `internal/model.ValidateModel` to also reject `unsafeAllowDirectEgress: true` under `strict`. This requires no `api/v1alpha1` schema change and should be tightened in `internal/intent`/`internal/model` during Wave 2 (`W2-P04`) / Wave 4 (`W4-P08`).
2. **Runtime enforcement of `C-01` (`exec.Command` argv, zero `sh -c`) and `C-03` (snapshot rejection on `IncompatibleWithMemorySnapshot`)**: Schema/intent flagging is complete in Wave 1; runtime compiler enforcement remains gated on `W2-P04`, `W3-P03`, `W4-P07`, and `W4-P08`.
