package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// OpenClawPhase is a concise high-level summary of the OpenClaw workload lifecycle.
// +kubebuilder:validation:Enum=Pending;Provisioning;Ready;Degraded;Failed;Suspended
type OpenClawPhase string

const (
	// OpenClawPhasePending indicates the workload has been accepted and is awaiting scheduling.
	OpenClawPhasePending OpenClawPhase = "Pending"
	// OpenClawPhaseProvisioning indicates runtime, storage, or gateway resources are being provisioned.
	OpenClawPhaseProvisioning OpenClawPhase = "Provisioning"
	// OpenClawPhaseReady indicates the workload is running and all required conditions are satisfied.
	OpenClawPhaseReady OpenClawPhase = "Ready"
	// OpenClawPhaseDegraded indicates the workload is running with reduced durability or active security warnings.
	OpenClawPhaseDegraded OpenClawPhase = "Degraded"
	// OpenClawPhaseFailed indicates the workload cannot start or reconcile due to a policy or capability error.
	OpenClawPhaseFailed OpenClawPhase = "Failed"
	// OpenClawPhaseSuspended indicates the workload is intentionally suspended.
	OpenClawPhaseSuspended OpenClawPhase = "Suspended"
)

// DurabilityTier reports the active backend-neutral persistence durability tier.
// +kubebuilder:validation:Enum=ExternalStorage;SyncCheckpoint;Ephemeral
type DurabilityTier string

const (
	// DurabilityTierExternalStorage indicates state is backed by durable external block or file storage.
	DurabilityTierExternalStorage DurabilityTier = "ExternalStorage"
	// DurabilityTierSyncCheckpoint indicates state is persisted via periodic checkpoint synchronization.
	DurabilityTierSyncCheckpoint DurabilityTier = "SyncCheckpoint"
	// DurabilityTierEphemeral indicates state is ephemeral and will not survive workload replacement.
	DurabilityTierEphemeral DurabilityTier = "Ephemeral"
)

// StatusDiagnostics holds optional advanced diagnostic details without exposing
// backend-specific object names in normal status.
type StatusDiagnostics struct {
	// LastCapabilityError records the most recent capability or compatibility error, if any.
	// +optional
	LastCapabilityError string `json:"lastCapabilityError,omitempty" yaml:"lastCapabilityError,omitempty"`

	// Warnings lists non-fatal operational or security warnings.
	// +optional
	Warnings []string `json:"warnings,omitempty" yaml:"warnings,omitempty"`
}

// OpenClawStatus reports the observed state of an OpenClaw workload.
type OpenClawStatus struct {
	// ObservedGeneration is the most recent metadata.generation observed by the controller.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty" yaml:"observedGeneration,omitempty"`

	// Phase is a concise high-level summary of the workload's lifecycle state.
	// +optional
	Phase OpenClawPhase `json:"phase,omitempty" yaml:"phase,omitempty"`

	// Target is the observed active runtime target where the workload is running.
	// +optional
	Target RuntimeTarget `json:"target,omitempty" yaml:"target,omitempty"`

	// DurabilityTier is the observed backend-neutral persistence durability tier.
	// +optional
	DurabilityTier DurabilityTier `json:"durabilityTier,omitempty" yaml:"durabilityTier,omitempty"`

	// Endpoint is a concise user-facing address for reaching the workload, if applicable.
	// +optional
	Endpoint string `json:"endpoint,omitempty" yaml:"endpoint,omitempty"`

	// Conditions represent the latest available observations of the workload's state.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty" yaml:"conditions,omitempty"`

	// Diagnostics contains optional advanced troubleshooting details.
	// +optional
	Diagnostics *StatusDiagnostics `json:"diagnostics,omitempty" yaml:"diagnostics,omitempty"`
}
