package v1alpha1

// CredentialExposeMode selects how a credential is made available to an OpenClaw workload.
// +kubebuilder:validation:Enum=mediated;gateway;env
type CredentialExposeMode string

const (
	// CredentialExposeMediated injects the credential outbound via a host-scoped HTTP header
	// mediator while exposing only an opaque placeholder variable inside the sandbox.
	CredentialExposeMediated CredentialExposeMode = "mediated"

	// CredentialExposeGateway binds the credential exclusively to the model gateway;
	// the secret material is never exposed inside the agent sandbox.
	CredentialExposeGateway CredentialExposeMode = "gateway"

	// CredentialExposeEnv injects the credential directly into the sandbox environment.
	// Unsafe fallback: disabled by default, requires explicit unsafeAllowEnv opt-in,
	// forbidden under strict isolation, and incompatible with memory snapshots.
	CredentialExposeEnv CredentialExposeMode = "env"
)

// CredentialSpec declares an abstract credential reference and its exposure intent.
// Literal plaintext secret values are never permitted in this contract.
type CredentialSpec struct {
	// Source references external secret material without embedding plaintext values.
	// +kubebuilder:validation:Required
	Source CredentialSource `json:"source" yaml:"source"`

	// Expose determines how the credential is made available (mediated, gateway, or env).
	// Defaults to mediated.
	// +kubebuilder:default=mediated
	// +optional
	Expose CredentialExposeMode `json:"expose,omitempty" yaml:"expose,omitempty"`

	// Env is the sandbox environment variable name (placeholder for mediated mode,
	// direct variable name for unsafe env mode). Must be empty for gateway mode.
	// +optional
	Env string `json:"env,omitempty" yaml:"env,omitempty"`

	// Hosts lists destination DNS hostnames or leftmost single-label wildcards (*.example.com)
	// eligible for mediated credential injection. Required for mediated mode; every host
	// must be covered by an http or https rule in spec.network.allow.
	// +optional
	Hosts []string `json:"hosts,omitempty" yaml:"hosts,omitempty"`

	// Inject configures outbound HTTP header injection for mediated credentials.
	// Required for mediated mode.
	// +optional
	Inject *CredentialInjection `json:"inject,omitempty" yaml:"inject,omitempty"`

	// UnsafeAllowEnv is an explicit opt-in required when expose is set to env.
	// Forbidden when spec.isolation.level is strict.
	// +kubebuilder:default=false
	// +optional
	UnsafeAllowEnv bool `json:"unsafeAllowEnv,omitempty" yaml:"unsafeAllowEnv,omitempty"`
}

// CredentialSource references external secret material from an abstract secret store.
type CredentialSource struct {
	// SecretRef references a named secret and key.
	// +optional
	SecretRef *SecretKeyRef `json:"secretRef,omitempty" yaml:"secretRef,omitempty"`

	// Provider selects the abstract secret store backend.
	// +kubebuilder:validation:Enum=default;env;vault;aws;gcp;1password
	// +kubebuilder:default=default
	// +optional
	Provider string `json:"provider,omitempty" yaml:"provider,omitempty"`
}

// SecretKeyRef identifies a specific key within a named secret.
type SecretKeyRef struct {
	// Name is the secret name.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name" yaml:"name"`

	// Key is the key within the secret.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	Key string `json:"key" yaml:"key"`
}

// CredentialInjection describes how a mediated credential is injected into outbound requests.
type CredentialInjection struct {
	// Location specifies where the credential is placed in outbound requests.
	// Only HTTP header injection is portable across backends.
	// +kubebuilder:validation:Enum=header
	// +kubebuilder:default=header
	// +optional
	Location string `json:"location,omitempty" yaml:"location,omitempty"`

	// Header is the RFC 7230 HTTP header field name to populate (e.g. Authorization).
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	Header string `json:"header" yaml:"header"`

	// Prefix is an optional literal prefix prepended to the secret value (e.g. "Bearer ").
	// +optional
	Prefix string `json:"prefix,omitempty" yaml:"prefix,omitempty"`
}
