# W1-P01: OpenClaw CRD and API Conventions

- **Phase**: `W1-P01`
- **Date**: `2026-11-21`
- **Governing ADRs**: `ADR-001`, `ADR-004`, `ADR-014`
- **API Group / Version**: `kubeclaw.ai/v1alpha1`
- **Primary Resource**: `kind: OpenClaw` (`openclaws.kubeclaw.ai`, shortName `oc`, scope `Namespaced`)

---

## 1. Resource Model & Naming Conventions

1. **API Group**: `kubeclaw.ai` (sole public intent group; zero legacy Helm shims).
2. **Primary Kind**: `OpenClaw` (`OpenClawList`), `Namespaced` scope, `status` subresource enabled (`+kubebuilder:subresource:status`).
3. **File Organization** (`api/v1alpha1/`):
   - `doc.go`, `groupversion_info.go`, `openclaw_types.go` — top-level resource, scheme registration, `//go:generate` entrypoint.
   - `runtime_types.go` — `RuntimeSpec`, `IsolationSpec`, `ScaleSpec` (`W1-P03`).
   - `network_types.go` — `NetworkSpec`, `NetworkAllowRule`, capability-gated extensions (`W1-P04`).
   - `credential_types.go` — `CredentialSpec`, `CredentialSource`, `SecretKeyRef`, injection intent (`W1-P05`).
   - `model_types.go` — `ModelSpec`, provider/model allowlists, limits, gateway policy (`W1-P06`).
   - `storage_types.go` & `tool_types.go` — `PersistenceSpec`, `ToolsSpec` (`W1-P07`).
   - `status_types.go` — `OpenClawStatus` and deterministic conditions (`W1-P08`).
   - `zz_generated.deepcopy.go` — deterministic generated `DeepCopyInto` / `DeepCopy` / `DeepCopyObject`.
4. **Strict Abstraction Rule**: Backend primitives (`Actor`, `ActorTemplate`, `WorkerPool`, `SandboxConfig`, `CSIDriverConfig`, `RuntimeClass`, `EgressPolicy`, `Agentgateway`, `kagent`, `sbx`, `gVisor`, `runsc`, `durableDir`, `LiteLLM`, `Blocky`) are forbidden in `api/v1alpha1/**` and `config/crd/**`.

---

## 2. Versioning & Deprecation Policy

- **`v1alpha1`**: Pre-GA intent API. Frozen at `W1-P10` for Waves 2–8 backend implementation; no backend phase may mutate `api/v1alpha1` without reopening `W1-P10`.
- **Graduation to `v1beta1` / `v1`**:
  - `v1beta1`: Requires Wave 5 cross-backend parity gate + Wave 8 security/resilience gate; introduces conversion webhooks if schema shape changes; fields deprecated in `v1beta1` remain served for at least 2 minor releases or 6 months.
  - `v1`: Requires multi-cluster production conformance; backward-compatible additive changes only; breaking removals require a new major version with conversion support and at least 12 months / 3 minor releases deprecation window.
- **No Helm Compatibility**: Legacy `charts/kubeclaw/values.yaml` is intentionally not mapped or bridged (`ADR-001`, `ADR-014`).

---

## 3. Defaulting vs. Explicit User Intent Rules

1. **Pointer-for-Tri-State Rule**: Optional booleans and integers whose omission carries distinct policy meaning (`persistence.enabled`, `tools.shell`, `tools.browser`, `tools.git`, `scale.minReady`, `scale.maxSessions`, `network.allow[].port`) use pointer types (`*bool`, `*int32`) in `api/v1alpha1` so the normalizer (`W1-P02`, `internal/intent`) can distinguish **omitted (defaulted)** from **explicitly set by user**.
2. **Secure-by-Default Normalization**:
   - `spec.runtime.target`: defaults to `"local"` when omitted.
   - `spec.isolation.level`: defaults to `"sandboxed"` when omitted (fail-closed; never falls back to unsandboxed execution).
   - `spec.network.default`: defaults to `"deny"` when omitted; any non-`"deny"` value is rejected at schema and compiler layers.
   - `spec.network.allow[].protocol`: defaults to `"https"` when omitted; `https` defaults port to `443`, `http` to `80`; `tls` requires an explicit `port`.
   - `spec.credentials[*].expose`: defaults to `"mediated"` when omitted; `"env"` requires explicit unsafe opt-in (`C-03`).
   - `spec.persistence.enabled`, `spec.tools.{shell,browser,git}`: default to `true` when omitted.
3. **Strict Decoding**: Config files and CLI manifests MUST decode with `KnownFields(true)` (`W1-P09`) so typos and obsolete Helm keys fail closed instead of being silently dropped.

---

## 4. Deterministic Schema Generation

- `make generate` invokes `go generate ./api/...` -> `go run ./cmd/crdgen`.
- `api/v1alpha1/cmd/crdgen` parses `api/v1alpha1/*.go` via Go's standard `go/ast` + `+kubebuilder:*` markers and emits:
  - `api/v1alpha1/zz_generated.deepcopy.go` (formatted with `go/format`)
  - `config/crd/bases/kubeclaw.ai_openclaws.yaml` (sorted deterministic `apiextensions.k8s.io/v1` `CustomResourceDefinition`)
- Zero external binary downloads are required; consecutive `make generate` runs produce identical byte-for-byte output.
