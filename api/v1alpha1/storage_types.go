package v1alpha1

// RetentionPolicy defines what happens to durable state when an OpenClaw workload is deleted.
// +kubebuilder:validation:Enum=retain;delete
type RetentionPolicy string

const (
	// RetentionPolicyRetain preserves durable workspace and application state after workload deletion.
	RetentionPolicyRetain RetentionPolicy = "retain"
	// RetentionPolicyDelete removes durable workspace and application state when the workload is deleted.
	RetentionPolicyDelete RetentionPolicy = "delete"
)

// PersistenceSpec defines outcome-oriented durable storage intent.
type PersistenceSpec struct {
	// Enabled enables durable persistence for user workspace and OpenClaw application state.
	// +kubebuilder:default=true
	// +optional
	Enabled *bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`

	// Size is the requested durable capacity (Kubernetes resource quantity, e.g. 20Gi).
	// +kubebuilder:default="20Gi"
	// +optional
	Size string `json:"size,omitempty" yaml:"size,omitempty"`

	// Retention controls whether durable state is retained or deleted when the workload is removed.
	// +kubebuilder:default=retain
	// +optional
	Retention RetentionPolicy `json:"retention,omitempty" yaml:"retention,omitempty"`
}
