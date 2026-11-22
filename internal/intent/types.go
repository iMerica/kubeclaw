package intent

// RuntimeTarget identifies the normalized workload placement target.
type RuntimeTarget string

const (
	TargetLocal      RuntimeTarget = "local"
	TargetKubernetes RuntimeTarget = "kubernetes"
)

// IsolationLevel identifies the normalized workload isolation posture.
type IsolationLevel string

const (
	IsolationSandboxed IsolationLevel = "sandboxed"
	IsolationStrict    IsolationLevel = "strict"
)

// CredentialExposeMode selects how a credential is exposed to the workload.
type CredentialExposeMode string

const (
	CredentialExposeMediated CredentialExposeMode = "mediated"
	CredentialExposeGateway  CredentialExposeMode = "gateway"
	CredentialExposeEnv      CredentialExposeMode = "env"
)

// ModelProvider identifies an upstream model provider.
type ModelProvider string

const (
	ModelProviderAnthropic ModelProvider = "anthropic"
	ModelProviderOpenAI    ModelProvider = "openai"
	ModelProviderGemini    ModelProvider = "gemini"
	ModelProviderVertex    ModelProvider = "vertex"
	ModelProviderCustom    ModelProvider = "custom"
)

// RetentionPolicy defines durable state retention when a workload is deleted.
type RetentionPolicy string

const (
	RetentionRetain RetentionPolicy = "retain"
	RetentionDelete RetentionPolicy = "delete"
)

// FieldOrigin records whether a normalized policy field was explicitly
// specified by the user or populated via secure-by-default normalization.
type FieldOrigin string

const (
	OriginDefaulted FieldOrigin = "defaulted"
	OriginExplicit  FieldOrigin = "explicit"
)

// OriginOf converts an explicitness boolean into a FieldOrigin.
func OriginOf(explicit bool) FieldOrigin {
	if explicit {
		return OriginExplicit
	}
	return OriginDefaulted
}

// ExplicitFields tracks whether defaultable policy fields were explicitly set
// in the source specification or populated with defaults during normalization.
type ExplicitFields struct {
	TargetExplicit               bool
	IsolationExplicit            bool
	ScaleMinReadyExplicit        bool
	ScaleMaxSessionsExplicit     bool
	IdleSuspendExplicit          bool
	NetworkDefaultExplicit       bool
	PersistenceEnabledExplicit   bool
	PersistenceSizeExplicit      bool
	PersistenceRetentionExplicit bool
	ToolsShellExplicit           bool
	ToolsBrowserExplicit         bool
	ToolsGitExplicit             bool
	ModelGatewayRequiredExplicit bool
	ModelLimitsRPMExplicit       bool
	ModelLimitsTPMExplicit       bool
}

// OpenClawIntent is the backend-neutral, fully validated and defaulted internal
// representation of an OpenClaw workload specification. It is decoupled from
// Kubernetes API types and contains zero backend-specific runtime primitives.
type OpenClawIntent struct {
	Name        string
	Namespace   string
	Generation  int64
	Runtime     RuntimeIntent
	Isolation   IsolationIntent
	Scale       ScaleIntent
	Network     NetworkIntent
	Credentials []CredentialIntent
	Model       ModelIntent
	Persistence PersistenceIntent
	Tools       ToolsIntent
	Explicit    ExplicitFields
}

// HasUnsafeEnvCredentials reports whether any declared credential uses direct
// environment injection (unsafe fallback mode).
func (i *OpenClawIntent) HasUnsafeEnvCredentials() bool {
	if i == nil {
		return false
	}
	for _, c := range i.Credentials {
		if c.Expose == CredentialExposeEnv {
			return true
		}
	}
	return false
}

// RuntimeIntent captures normalized placement intent.
type RuntimeIntent struct {
	Target RuntimeTarget
}

// IsolationIntent captures normalized sandbox isolation posture.
type IsolationIntent struct {
	Level IsolationLevel
}

// ScaleIntent captures normalized readiness, concurrency, and suspension intent.
type ScaleIntent struct {
	MinReady    int32
	MaxSessions int32
	IdleSuspend bool
}

// NetworkIntent captures the normalized default-deny outbound network policy.
type NetworkIntent struct {
	Default    string
	Allow      []NetworkAllowRuleIntent
	Extensions *NetworkExtensionsIntent
}

// NetworkAllowRuleIntent represents a validated outbound allow rule.
type NetworkAllowRuleIntent struct {
	Host             string
	Port             int32
	Protocol         string
	PortExplicit     bool
	ProtocolExplicit bool
}

// NetworkExtensionsIntent holds validated non-portable network controls.
// Always nil when Target is kubernetes.
type NetworkExtensionsIntent struct {
	Deny                 []NetworkDenyRuleIntent
	HTTPConstraints      []NetworkHTTPConstraintIntent
	CIDRs                []string
	AllowWebSocketOnHTTP bool
}

// NetworkDenyRuleIntent represents a validated explicit deny rule.
type NetworkDenyRuleIntent struct {
	Host             string
	Port             int32
	Protocol         string
	PortExplicit     bool
	ProtocolExplicit bool
}

// NetworkHTTPConstraintIntent narrows an allowed HTTP/HTTPS host by methods and paths.
type NetworkHTTPConstraintIntent struct {
	Host    string
	Methods []string
	Paths   []string
}

// CredentialIntent captures a validated, normalized credential binding.
type CredentialIntent struct {
	Name                           string
	Provider                       string
	SecretName                     string
	SecretKey                      string
	Expose                         CredentialExposeMode
	Env                            string
	Hosts                          []string
	Inject                         *CredentialInjectionIntent
	UnsafeAllowEnv                 bool
	IncompatibleWithMemorySnapshot bool
	ProviderExplicit               bool
	ExposeExplicit                 bool
	InjectLocationExplicit         bool
}

// CredentialInjectionIntent describes validated outbound HTTP header injection.
type CredentialInjectionIntent struct {
	Location string
	Header   string
	Prefix   string
}

// ModelIntent captures normalized model provider and governance policy.
type ModelIntent struct {
	Provider           ModelProvider
	Model              string
	AllowedModels      []string
	Fallbacks          []ModelFallbackIntent
	Limits             ModelLimitsIntent
	Gateway            ModelGatewayIntent
	BaseURL            string
	GatewayCredentials []string
}

// ModelFallbackIntent represents an ordered fallback model target.
type ModelFallbackIntent struct {
	Provider ModelProvider
	Model    string
}

// ModelLimitsIntent captures validated request and token rate ceilings.
type ModelLimitsIntent struct {
	RequestsPerMinute *int32
	TokensPerMinute   *int32
}

// ModelGatewayIntent captures normalized model gateway enforcement posture.
type ModelGatewayIntent struct {
	Required                bool
	UnsafeAllowDirectEgress bool
}

// PersistenceIntent captures normalized durable storage intent and tier guarantees.
type PersistenceIntent struct {
	Enabled   bool
	Size      string
	SizeBytes int64
	Retention RetentionPolicy
	Contract  PersistenceContractIntent
}

// PersistenceContractIntent captures backend-neutral durability invariants across tiers.
type PersistenceContractIntent struct {
	Tiers                  []PersistenceTierIntent
	ZeroSecretsInSnapshots bool
	CanonicalMountNames    []string
	WorkspaceOwnerUID      int64
}

// PersistenceTierIntent describes a single tier in the durability contract.
type PersistenceTierIntent struct {
	Tier                 string
	Number               int
	Name                 string
	MountName            string
	MountPath            string
	DurableAcrossCrash   bool
	DurableAcrossUpgrade bool
	IncludedInSnapshots  bool
	ZeroSecretsRequired  bool
	ActivationOnly       bool
	Description          string
}

// ToolsIntent captures normalized agent tool capabilities and browser security policy.
type ToolsIntent struct {
	Shell         bool
	Browser       bool
	Git           bool
	BrowserPolicy *BrowserIsolationIntent
}

// BrowserIsolationIntent captures mandatory isolation invariants for browser automation.
type BrowserIsolationIntent struct {
	SeparateSandbox              bool
	WorkspaceAccess              bool
	StateAccess                  bool
	CredentialAccess             bool
	AllowNoSandbox               bool
	ReadOnlyRootFilesystem       bool
	RunAsNonRoot                 bool
	DropAllCapabilities          bool
	AllowPrivilegeEscalation     bool
	AutomountServiceAccountToken bool
	EgressFollowsNetworkPolicy   bool
	BlockedURLSchemes            []string
	BlockedCIDRs                 []string
}
