package status

import (
	"fmt"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

// Canonical condition types for OpenClawStatus.Conditions.
const (
	ConditionReady                 = "Ready"
	ConditionSandboxVerified       = "SandboxVerified"
	ConditionPolicyEnforced        = "PolicyEnforced"
	ConditionCredentialsMediated   = "CredentialsMediated"
	ConditionStorageReady          = "StorageReady"
	ConditionModelGatewayReady     = "ModelGatewayReady"
	ConditionCapabilitiesSatisfied = "CapabilitiesSatisfied"
)

// Canonical machine-readable condition reasons.
const (
	ReasonReady                      = "Ready"
	ReasonCapabilityUnsupported      = "CapabilityUnsupported"
	ReasonPolicyViolation            = "PolicyViolation"
	ReasonUnsafeEnvCredentialsActive = "UnsafeEnvCredentialsActive"
	ReasonSandboxUnavailable         = "SandboxUnavailable"
	ReasonDegradedDurability         = "DegradedDurability"
	ReasonReconciling                = "Reconciling"
	ReasonStorageUnavailable         = "StorageUnavailable"
	ReasonModelGatewayUnavailable    = "ModelGatewayUnavailable"
	ReasonFailed                     = "Failed"
	ReasonSuspended                  = "Suspended"
)

// requiredBlockingConditions defines the deterministic priority order for Ready rollup.
var requiredBlockingConditions = []string{
	ConditionCapabilitiesSatisfied,
	ConditionSandboxVerified,
	ConditionPolicyEnforced,
	ConditionStorageReady,
	ConditionModelGatewayReady,
}

// GetCondition returns the condition with the given type if present.
func GetCondition(status *v1alpha1.OpenClawStatus, condType string) (metav1.Condition, bool) {
	if status == nil {
		return metav1.Condition{}, false
	}
	for _, c := range status.Conditions {
		if c.Type == condType {
			return c, true
		}
	}
	return metav1.Condition{}, false
}

// SetCondition upserts cond on status, preserving LastTransitionTime when Status
// is unchanged and keeping status.Conditions sorted deterministically by Type.
func SetCondition(status *v1alpha1.OpenClawStatus, cond metav1.Condition, now metav1.Time) {
	if status == nil {
		return
	}
	if now.IsZero() {
		now = metav1.Now()
	}

	idx := -1
	for i, existing := range status.Conditions {
		if existing.Type == cond.Type {
			idx = i
			break
		}
	}

	if idx >= 0 {
		existing := status.Conditions[idx]
		if existing.Status == cond.Status {
			if !existing.LastTransitionTime.IsZero() {
				cond.LastTransitionTime = existing.LastTransitionTime
			} else if cond.LastTransitionTime.IsZero() {
				cond.LastTransitionTime = now
			}
		} else if cond.LastTransitionTime.IsZero() {
			cond.LastTransitionTime = now
		}
		status.Conditions[idx] = cond
	} else {
		if cond.LastTransitionTime.IsZero() {
			cond.LastTransitionTime = now
		}
		status.Conditions = append(status.Conditions, cond)
	}

	slices.SortFunc(status.Conditions, func(a, b metav1.Condition) int {
		return strings.Compare(a.Type, b.Type)
	})
}

// HasUnsafeEnvCredentials reports whether any declared credential uses expose: env.
func HasUnsafeEnvCredentials(spec v1alpha1.OpenClawSpec) bool {
	for _, cred := range spec.Credentials {
		if cred.Expose == v1alpha1.CredentialExposeEnv {
			return true
		}
	}
	return false
}

// EvaluateCredentialsCondition enforces C-03 by returning CredentialsMediated=False
// with reason UnsafeEnvCredentialsActive whenever expose: env is active.
func EvaluateCredentialsCondition(spec v1alpha1.OpenClawSpec, observedGeneration int64, now metav1.Time) metav1.Condition {
	if now.IsZero() {
		now = metav1.Now()
	}
	if HasUnsafeEnvCredentials(spec) {
		return metav1.Condition{
			Type:               ConditionCredentialsMediated,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: observedGeneration,
			LastTransitionTime: now,
			Reason:             ReasonUnsafeEnvCredentialsActive,
			Message:            "One or more credentials use expose=env; secret material is not mediated.",
		}
	}
	return metav1.Condition{
		Type:               ConditionCredentialsMediated,
		Status:             metav1.ConditionTrue,
		ObservedGeneration: observedGeneration,
		LastTransitionTime: now,
		Reason:             ReasonReady,
		Message:            "All declared credentials use mediated or gateway exposure.",
	}
}

// RecordCapabilityError updates CapabilitiesSatisfied and Diagnostics.LastCapabilityError.
func RecordCapabilityError(status *v1alpha1.OpenClawStatus, err error, observedGeneration int64, now metav1.Time) {
	if status == nil {
		return
	}
	if err != nil {
		if status.Diagnostics == nil {
			status.Diagnostics = &v1alpha1.StatusDiagnostics{}
		}
		status.Diagnostics.LastCapabilityError = err.Error()
		SetCondition(status, metav1.Condition{
			Type:               ConditionCapabilitiesSatisfied,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: observedGeneration,
			Reason:             ReasonCapabilityUnsupported,
			Message:            err.Error(),
		}, now)
		return
	}

	if status.Diagnostics != nil {
		status.Diagnostics.LastCapabilityError = ""
	}
	SetCondition(status, metav1.Condition{
		Type:               ConditionCapabilitiesSatisfied,
		Status:             metav1.ConditionTrue,
		ObservedGeneration: observedGeneration,
		Reason:             ReasonReady,
		Message:            "All requested capabilities are satisfied by the active target.",
	}, now)
}

// ComputeReadyCondition derives the top-level Ready condition from component conditions.
func ComputeReadyCondition(status *v1alpha1.OpenClawStatus, observedGeneration int64, now metav1.Time) metav1.Condition {
	if now.IsZero() {
		now = metav1.Now()
	}

	var pending []string
	for _, condType := range requiredBlockingConditions {
		c, ok := GetCondition(status, condType)
		if !ok || c.Status == metav1.ConditionUnknown {
			pending = append(pending, condType)
			continue
		}
		if c.Status == metav1.ConditionFalse {
			reason := c.Reason
			if reason == "" {
				reason = ReasonFailed
			}
			return metav1.Condition{
				Type:               ConditionReady,
				Status:             metav1.ConditionFalse,
				ObservedGeneration: observedGeneration,
				LastTransitionTime: now,
				Reason:             reason,
				Message:            c.Message,
			}
		}
	}

	credCond, hasCred := GetCondition(status, ConditionCredentialsMediated)
	if !hasCred || credCond.Status == metav1.ConditionUnknown {
		pending = append(pending, ConditionCredentialsMediated)
	} else if credCond.Status == metav1.ConditionFalse && credCond.Reason != ReasonUnsafeEnvCredentialsActive {
		reason := credCond.Reason
		if reason == "" {
			reason = ReasonPolicyViolation
		}
		return metav1.Condition{
			Type:               ConditionReady,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: observedGeneration,
			LastTransitionTime: now,
			Reason:             reason,
			Message:            credCond.Message,
		}
	}

	if len(pending) > 0 {
		return metav1.Condition{
			Type:               ConditionReady,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: observedGeneration,
			LastTransitionTime: now,
			Reason:             ReasonReconciling,
			Message:            fmt.Sprintf("Waiting for conditions: %s.", strings.Join(pending, ", ")),
		}
	}

	msg := "OpenClaw workload is ready."
	if hasCred && credCond.Status == metav1.ConditionFalse && credCond.Reason == ReasonUnsafeEnvCredentialsActive {
		msg = "OpenClaw workload is ready with unsafe environment credentials active."
	}

	return metav1.Condition{
		Type:               ConditionReady,
		Status:             metav1.ConditionTrue,
		ObservedGeneration: observedGeneration,
		LastTransitionTime: now,
		Reason:             ReasonReady,
		Message:            msg,
	}
}

// ComputePhase derives a concise OpenClawPhase from status conditions and durability tier.
func ComputePhase(status *v1alpha1.OpenClawStatus) v1alpha1.OpenClawPhase {
	if status == nil {
		return v1alpha1.OpenClawPhasePending
	}

	if capCond, ok := GetCondition(status, ConditionCapabilitiesSatisfied); ok && capCond.Status == metav1.ConditionFalse {
		return v1alpha1.OpenClawPhaseFailed
	}
	if polCond, ok := GetCondition(status, ConditionPolicyEnforced); ok && polCond.Status == metav1.ConditionFalse {
		return v1alpha1.OpenClawPhaseFailed
	}
	if sandboxCond, ok := GetCondition(status, ConditionSandboxVerified); ok && sandboxCond.Status == metav1.ConditionFalse && sandboxCond.Reason == ReasonSuspended {
		return v1alpha1.OpenClawPhaseSuspended
	}

	readyCond, hasReady := GetCondition(status, ConditionReady)
	if hasReady && readyCond.Status == metav1.ConditionTrue {
		if credCond, ok := GetCondition(status, ConditionCredentialsMediated); ok &&
			credCond.Status == metav1.ConditionFalse &&
			credCond.Reason == ReasonUnsafeEnvCredentialsActive {
			return v1alpha1.OpenClawPhaseDegraded
		}
		if stCond, ok := GetCondition(status, ConditionStorageReady); ok && stCond.Reason == ReasonDegradedDurability {
			return v1alpha1.OpenClawPhaseDegraded
		}
		return v1alpha1.OpenClawPhaseReady
	}

	if hasReady && readyCond.Reason == ReasonReconciling {
		return v1alpha1.OpenClawPhaseProvisioning
	}
	if hasReady && readyCond.Status == metav1.ConditionFalse {
		return v1alpha1.OpenClawPhaseFailed
	}

	return v1alpha1.OpenClawPhasePending
}

// Summary returns a concise, backend-neutral human-readable status summary.
func Summary(status *v1alpha1.OpenClawStatus) string {
	if status == nil {
		return "phase=Pending"
	}

	phase := status.Phase
	if phase == "" {
		phase = ComputePhase(status)
	}

	parts := []string{fmt.Sprintf("phase=%s", phase)}
	if status.Target != "" {
		parts = append(parts, fmt.Sprintf("target=%s", status.Target))
	}
	if status.DurabilityTier != "" {
		parts = append(parts, fmt.Sprintf("durability=%s", status.DurabilityTier))
	}
	if ready, ok := GetCondition(status, ConditionReady); ok {
		parts = append(parts, fmt.Sprintf("ready=%s(%s)", ready.Status, ready.Reason))
	}
	if status.Diagnostics != nil {
		if status.Diagnostics.LastCapabilityError != "" {
			parts = append(parts, fmt.Sprintf("capabilityError=%q", status.Diagnostics.LastCapabilityError))
		}
		if len(status.Diagnostics.Warnings) > 0 {
			parts = append(parts, fmt.Sprintf("warnings=%d", len(status.Diagnostics.Warnings)))
		}
	}

	return strings.Join(parts, " ")
}
