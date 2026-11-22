package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// OpenClaw is the stable, backend-neutral user contract for deploying and
// governing an OpenClaw agent workload across local and production environments.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=openclaws,singular=openclaw,shortName=oc,scope=Namespaced,categories=kubeclaw
// +kubebuilder:printcolumn:name="Target",type=string,JSONPath=`.spec.runtime.target`
// +kubebuilder:printcolumn:name="Model",type=string,JSONPath=`.spec.model.model`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type OpenClaw struct {
	metav1.TypeMeta   `json:",inline" yaml:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty" yaml:"metadata,omitempty"`

	// Spec defines the desired backend-neutral state of the OpenClaw workload.
	// +kubebuilder:validation:Required
	Spec OpenClawSpec `json:"spec" yaml:"spec"`

	// Status reports observed state and deterministic conditions for the workload.
	// +optional
	Status OpenClawStatus `json:"status,omitempty" yaml:"status,omitempty"`
}

// OpenClawSpec defines the desired state of an OpenClaw workload.
// Changing only spec.runtime.target moves the same policy and configuration
// between local and production environments without rewriting user intent.
type OpenClawSpec struct {
	// Runtime specifies workload placement (local or kubernetes).
	// +optional
	Runtime RuntimeSpec `json:"runtime,omitempty" yaml:"runtime,omitempty"`

	// Model specifies LLM provider, model allowlist, and governance policy.
	// +optional
	Model ModelSpec `json:"model,omitempty" yaml:"model,omitempty"`

	// Isolation specifies the required workload isolation level.
	// +optional
	Isolation IsolationSpec `json:"isolation,omitempty" yaml:"isolation,omitempty"`

	// Persistence specifies durable user workspace and application state intent.
	// +optional
	Persistence PersistenceSpec `json:"persistence,omitempty" yaml:"persistence,omitempty"`

	// Network specifies default-deny outbound egress policy.
	// +optional
	Network NetworkSpec `json:"network,omitempty" yaml:"network,omitempty"`

	// Credentials declares abstract secret references and exposure modes keyed by logical name.
	// Literal secret values are never permitted in this resource.
	// +optional
	Credentials map[string]CredentialSpec `json:"credentials,omitempty" yaml:"credentials,omitempty"`

	// Tools specifies enabled agent capabilities (shell, browser, git).
	// +optional
	Tools ToolsSpec `json:"tools,omitempty" yaml:"tools,omitempty"`

	// Scale specifies readiness and concurrency intent.
	// +optional
	Scale ScaleSpec `json:"scale,omitempty" yaml:"scale,omitempty"`
}

// OpenClawList contains a list of OpenClaw resources.
//
// +kubebuilder:object:root=true
type OpenClawList struct {
	metav1.TypeMeta `json:",inline" yaml:",inline"`
	metav1.ListMeta `json:"metadata,omitempty" yaml:"metadata,omitempty"`
	Items           []OpenClaw `json:"items" yaml:"items"`
}
