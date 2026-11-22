package v1alpha1

// ModelProvider identifies an upstream model provider.
// +kubebuilder:validation:Enum=anthropic;openai;gemini;vertex;custom
type ModelProvider string

const (
	// ModelProviderAnthropic selects Anthropic models.
	ModelProviderAnthropic ModelProvider = "anthropic"
	// ModelProviderOpenAI selects OpenAI models.
	ModelProviderOpenAI ModelProvider = "openai"
	// ModelProviderGemini selects Google Gemini API models.
	ModelProviderGemini ModelProvider = "gemini"
	// ModelProviderVertex selects Google Cloud Vertex AI models.
	ModelProviderVertex ModelProvider = "vertex"
	// ModelProviderCustom selects a custom HTTPS model endpoint.
	ModelProviderCustom ModelProvider = "custom"
)

// ModelSpec defines gateway-neutral model provider and governance intent.
type ModelSpec struct {
	// Provider identifies the primary model provider (anthropic, openai, gemini, vertex, custom).
	// +optional
	Provider ModelProvider `json:"provider,omitempty" yaml:"provider,omitempty"`

	// Model is the primary model identifier.
	// +optional
	Model string `json:"model,omitempty" yaml:"model,omitempty"`

	// AllowedModels restricts the set of models the workload is permitted to invoke.
	// When non-empty, the primary Model must be included in this list.
	// +optional
	AllowedModels []string `json:"allowedModels,omitempty" yaml:"allowedModels,omitempty"`

	// Fallbacks defines ordered fallback provider/model pairs if the primary provider is unavailable.
	// +optional
	Fallbacks []ModelFallback `json:"fallbacks,omitempty" yaml:"fallbacks,omitempty"`

	// Limits defines optional request and token rate ceilings for model usage.
	// +optional
	Limits *ModelLimits `json:"limits,omitempty" yaml:"limits,omitempty"`

	// Gateway governs mediated model access and direct-provider egress policy.
	// +optional
	Gateway *ModelGatewayPolicy `json:"gateway,omitempty" yaml:"gateway,omitempty"`

	// BaseURL specifies the HTTPS base URL for the custom provider.
	// +optional
	BaseURL string `json:"baseURL,omitempty" yaml:"baseURL,omitempty"`
}

// ModelFallback defines an ordered fallback model target.
type ModelFallback struct {
	// Provider identifies the fallback model provider.
	// +kubebuilder:validation:Required
	Provider ModelProvider `json:"provider" yaml:"provider"`

	// Model is the fallback model identifier.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	Model string `json:"model" yaml:"model"`
}

// ModelLimits defines rate and token governance limits for model requests.
type ModelLimits struct {
	// RequestsPerMinute bounds maximum model requests per minute.
	// +kubebuilder:validation:Minimum=1
	// +optional
	RequestsPerMinute *int32 `json:"requestsPerMinute,omitempty" yaml:"requestsPerMinute,omitempty"`

	// TokensPerMinute bounds maximum model tokens per minute.
	// +kubebuilder:validation:Minimum=1
	// +optional
	TokensPerMinute *int32 `json:"tokensPerMinute,omitempty" yaml:"tokensPerMinute,omitempty"`
}

// ModelGatewayPolicy governs mediated model gateway enforcement and direct-provider egress.
type ModelGatewayPolicy struct {
	// Required enforces mediated access through the model gateway and rejects direct provider egress.
	// Defaults to true when omitted.
	// +kubebuilder:default=true
	// +optional
	Required *bool `json:"required,omitempty" yaml:"required,omitempty"`

	// UnsafeAllowDirectEgress explicitly permits direct outbound rules to the active provider's
	// upstream host even when gateway mediation is active. Defaults to false.
	// +kubebuilder:default=false
	// +optional
	UnsafeAllowDirectEgress bool `json:"unsafeAllowDirectEgress,omitempty" yaml:"unsafeAllowDirectEgress,omitempty"`
}
