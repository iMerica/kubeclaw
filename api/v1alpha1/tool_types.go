package v1alpha1

// ToolsSpec defines enabled agent tool capabilities.
type ToolsSpec struct {
	// Shell enables shell command execution inside the agent sandbox.
	// +kubebuilder:default=true
	// +optional
	Shell *bool `json:"shell,omitempty" yaml:"shell,omitempty"`

	// Browser enables isolated, credential-less, workspace-less browser automation.
	// +kubebuilder:default=true
	// +optional
	Browser *bool `json:"browser,omitempty" yaml:"browser,omitempty"`

	// Git enables git tooling inside the agent sandbox.
	// +kubebuilder:default=true
	// +optional
	Git *bool `json:"git,omitempty" yaml:"git,omitempty"`
}
