package compiler

import (
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// OperationKind identifies a backend-neutral desired operation in a compiled plan.
type OperationKind string

const (
	OperationEnsureStorage         OperationKind = "EnsureStorage"
	OperationApplyNetworkPolicy    OperationKind = "ApplyNetworkPolicy"
	OperationBindCredentials       OperationKind = "BindCredentials"
	OperationReconcileModelGateway OperationKind = "ReconcileModelGateway"
	OperationEnsureRuntime         OperationKind = "EnsureRuntime"
	OperationConfigureTelemetry    OperationKind = "ConfigureTelemetry"

	OperationDeleteTelemetry     OperationKind = "DeleteTelemetry"
	OperationDeleteRuntime       OperationKind = "DeleteRuntime"
	OperationDeleteModelGateway  OperationKind = "DeleteModelGateway"
	OperationUnbindCredentials   OperationKind = "UnbindCredentials"
	OperationDeleteNetworkPolicy OperationKind = "DeleteNetworkPolicy"
	OperationDeleteStorage       OperationKind = "DeleteStorage"
)

// PlanMode identifies whether a CompiledPlan represents an apply or teardown flow.
type PlanMode string

const (
	PlanModeApply    PlanMode = "apply"
	PlanModeTeardown PlanMode = "teardown"
)

// Operation represents a single deterministic, backend-neutral compilation step.
type Operation struct {
	ID        string              `json:"id"`
	Order     int                 `json:"order"`
	Kind      OperationKind       `json:"kind"`
	Component backend.Component   `json:"component"`
	Ref       backend.WorkloadRef `json:"ref"`
	Spec      OperationSpec       `json:"spec"`
	DependsOn []string            `json:"dependsOn,omitempty"`
	Hash      string              `json:"hash"`
}

// OperationSpec carries the typed, backend-neutral payload for an Operation.
// Exactly one field corresponding to Operation.Kind is populated.
type OperationSpec struct {
	Storage       *StorageOperationSpec       `json:"storage,omitempty"`
	NetworkPolicy *NetworkPolicyOperationSpec `json:"networkPolicy,omitempty"`
	Credentials   *CredentialsOperationSpec   `json:"credentials,omitempty"`
	ModelGateway  *ModelGatewayOperationSpec  `json:"modelGateway,omitempty"`
	Runtime       *RuntimeOperationSpec       `json:"runtime,omitempty"`
	Telemetry     *TelemetryOperationSpec     `json:"telemetry,omitempty"`
	Delete        *DeleteOperationSpec        `json:"delete,omitempty"`
}

// StorageOperationSpec defines normalized, deterministically ordered storage intent.
type StorageOperationSpec struct {
	Enabled                bool                           `json:"enabled"`
	Size                   string                         `json:"size"`
	SizeBytes              int64                          `json:"sizeBytes"`
	Retention              intent.RetentionPolicy         `json:"retention"`
	ZeroSecretsInSnapshots bool                           `json:"zeroSecretsInSnapshots"`
	CanonicalMountNames    []string                       `json:"canonicalMountNames,omitempty"`
	WorkspaceOwnerUID      int64                          `json:"workspaceOwnerUID"`
	Tiers                  []intent.PersistenceTierIntent `json:"tiers,omitempty"`
}

// NetworkPolicyOperationSpec defines normalized, sorted default-deny egress policy.
type NetworkPolicyOperationSpec struct {
	Default    string                          `json:"default"`
	Allow      []intent.NetworkAllowRuleIntent `json:"allow,omitempty"`
	Extensions *intent.NetworkExtensionsIntent `json:"extensions,omitempty"`
}

// CredentialsOperationSpec defines sorted, backend-neutral credential bindings.
type CredentialsOperationSpec struct {
	Credentials  []intent.CredentialIntent `json:"credentials,omitempty"`
	HasUnsafeEnv bool                      `json:"hasUnsafeEnv"`
	SnapshotSafe bool                      `json:"snapshotSafe"`
}

// ModelGatewayOperationSpec defines sorted model allowlists, ordered fallbacks, and limits.
type ModelGatewayOperationSpec struct {
	Provider           intent.ModelProvider         `json:"provider"`
	Model              string                       `json:"model"`
	AllowedModels      []string                     `json:"allowedModels,omitempty"`
	Fallbacks          []intent.ModelFallbackIntent `json:"fallbacks,omitempty"`
	Limits             intent.ModelLimitsIntent     `json:"limits"`
	Gateway            intent.ModelGatewayIntent    `json:"gateway"`
	BaseURL            string                       `json:"baseURL,omitempty"`
	GatewayCredentials []string                     `json:"gatewayCredentials,omitempty"`
}

// RuntimeOperationSpec defines workload placement, isolation, scaling, and tool intent.
type RuntimeOperationSpec struct {
	Target               intent.RuntimeTarget  `json:"target"`
	Isolation            intent.IsolationLevel `json:"isolation"`
	Scale                intent.ScaleIntent    `json:"scale"`
	Tools                intent.ToolsIntent    `json:"tools"`
	PersistenceEnabled   bool                  `json:"persistenceEnabled"`
	ModelGatewayRequired bool                  `json:"modelGatewayRequired"`
}

// TelemetryOperationSpec defines backend-neutral OpenTelemetry export intent.
type TelemetryOperationSpec struct {
	Config backend.TelemetryConfig `json:"config"`
}

// DeleteOperationSpec defines deterministic teardown behavior for a delete operation.
type DeleteOperationSpec struct {
	RetainStorage   bool                   `json:"retainStorage,omitempty"`
	RetentionPolicy intent.RetentionPolicy `json:"retentionPolicy,omitempty"`
}

// PlanRequirements summarizes every capability requested by the compiled plan
// for fail-closed capability negotiation against backend.Capabilities.
type PlanRequirements struct {
	IsolationLevel               intent.IsolationLevel         `json:"isolationLevel"`
	RequiresDefaultDeny          bool                          `json:"requiresDefaultDeny"`
	UsesSingleLabelWildcard      bool                          `json:"usesSingleLabelWildcard"`
	UsesMultiLabelWildcard       bool                          `json:"usesMultiLabelWildcard"`
	UsesExplicitDeny             bool                          `json:"usesExplicitDeny"`
	UsesHTTPConstraints          bool                          `json:"usesHttpConstraints"`
	UsesCIDRs                    bool                          `json:"usesCidrs"`
	UsesWebSocketOnHTTP          bool                          `json:"usesWebSocketOnHttp"`
	Protocols                    []string                      `json:"protocols,omitempty"`
	CredentialExposeModes        []intent.CredentialExposeMode `json:"credentialExposeModes,omitempty"`
	CredentialInjectionLocations []string                      `json:"credentialInjectionLocations,omitempty"`
	CredentialProviders          []string                      `json:"credentialProviders,omitempty"`
	HasUnsafeEnvCredentials      bool                          `json:"hasUnsafeEnvCredentials"`
	IncompatibleWithMemorySnapshot bool                        `json:"incompatibleWithMemorySnapshot"`
	ModelProviders               []intent.ModelProvider        `json:"modelProviders,omitempty"`
	RequiresModelGateway         bool                          `json:"requiresModelGateway"`
	RequiresRPM                  bool                          `json:"requiresRpm"`
	RequiresTPM                  bool                          `json:"requiresTpm"`
	RequiresFallbacks            bool                          `json:"requiresFallbacks"`
	AllowsDirectModelEgress      bool                          `json:"allowsDirectModelEgress"`
	RequiresPersistence          bool                          `json:"requiresPersistence"`
	RetentionPolicy              intent.RetentionPolicy        `json:"retentionPolicy,omitempty"`
	RequiresShell                bool                          `json:"requiresShell"`
	RequiresGit                  bool                          `json:"requiresGit"`
	RequiresBrowser              bool                          `json:"requiresBrowser"`
	RequiresIdleSuspend          bool                          `json:"requiresIdleSuspend"`
	MaxSessions                  int32                         `json:"maxSessions"`
	RequiresTelemetry            bool                          `json:"requiresTelemetry"`
}

// CompiledPlan is the deterministic, backend-neutral compilation output for an OpenClawIntent.
type CompiledPlan struct {
	Mode           PlanMode              `json:"mode"`
	Ref            backend.WorkloadRef   `json:"ref"`
	Target         intent.RuntimeTarget  `json:"target"`
	IsolationLevel intent.IsolationLevel `json:"isolationLevel"`
	Operations     []Operation           `json:"operations"`
	TeardownOrder  []OperationKind       `json:"teardownOrder"`
	Requirements   PlanRequirements      `json:"requirements"`
	SnapshotSafe   bool                  `json:"snapshotSafe"`
	Digest         string                `json:"digest"`
}

// OperationByID looks up an operation by ID within the compiled plan.
func (p *CompiledPlan) OperationByID(id string) (Operation, bool) {
	if p == nil {
		return Operation{}, false
	}
	for _, op := range p.Operations {
		if op.ID == id {
			return op, true
		}
	}
	return Operation{}, false
}

// OperationByKind looks up the first operation of kind within the compiled plan.
func (p *CompiledPlan) OperationByKind(kind OperationKind) (Operation, bool) {
	if p == nil {
		return Operation{}, false
	}
	for _, op := range p.Operations {
		if op.Kind == kind {
			return op, true
		}
	}
	return Operation{}, false
}
