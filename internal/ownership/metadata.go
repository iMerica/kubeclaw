package ownership

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
)

const (
	// LabelManagedBy identifies the controller managing a generated resource.
	LabelManagedBy = "kubeclaw.ai/managed-by"
	// LabelOwnerName records the owning OpenClaw resource name.
	LabelOwnerName = "kubeclaw.ai/owner-name"
	// LabelOwnerNamespace records the owning OpenClaw resource namespace.
	LabelOwnerNamespace = "kubeclaw.ai/owner-namespace"
	// LabelOwnerUID records the owning OpenClaw resource UID.
	LabelOwnerUID = "kubeclaw.ai/owner-uid"
	// LabelComponent identifies the backend-neutral component for the resource.
	LabelComponent = "kubeclaw.ai/component"
	// LabelTarget identifies the normalized runtime target for the resource.
	LabelTarget = "kubeclaw.ai/target"

	// LabelAppManagedBy is the standard Kubernetes managed-by label.
	LabelAppManagedBy = "app.kubernetes.io/managed-by"
	// LabelAppInstance is the standard Kubernetes instance label.
	LabelAppInstance = "app.kubernetes.io/instance"
	// LabelAppName is the standard Kubernetes application name label.
	LabelAppName = "app.kubernetes.io/name"

	// AnnotationGeneration records the reconciled OpenClaw metadata.generation.
	AnnotationGeneration = "kubeclaw.ai/generation"
	// AnnotationPlanDigest records the deterministic digest of the reconciled plan.
	AnnotationPlanDigest = "kubeclaw.ai/plan-digest"

	// ManagedByValue is the canonical manager identifier for KubeClaw resources.
	ManagedByValue = "kubeclaw"
	// AppNameValue is the canonical application name for managed OpenClaw workloads.
	AppNameValue = "openclaw"

	maxLabelValueLength = 63
)

var (
	// ErrInvalidAttribution indicates missing or mismatched ownership metadata.
	ErrInvalidAttribution = errors.New("invalid resource ownership attribution")
)

// OwnerRef captures backend-neutral ownership identity for an OpenClaw resource.
type OwnerRef struct {
	Namespace  string
	Name       string
	UID        string
	APIVersion string
	Kind       string
	Generation int64
	Target     string
}

// OwnerRefFromOpenClaw constructs an OwnerRef from an OpenClaw API object.
func OwnerRefFromOpenClaw(oc *v1alpha1.OpenClaw) OwnerRef {
	if oc == nil {
		return OwnerRef{}
	}
	apiVersion := oc.APIVersion
	if apiVersion == "" {
		apiVersion = v1alpha1.GroupVersion.String()
	}
	kind := oc.Kind
	if kind == "" {
		kind = v1alpha1.OpenClawKind
	}
	return OwnerRef{
		Namespace:  oc.Namespace,
		Name:       oc.Name,
		UID:        string(oc.UID),
		APIVersion: apiVersion,
		Kind:       kind,
		Generation: oc.Generation,
		Target:     string(oc.Spec.Runtime.Target),
	}
}

// Labels returns deterministic, RFC 1123-sanitized ownership labels for a component.
func Labels(owner OwnerRef, component backend.Component) map[string]string {
	labels := map[string]string{
		LabelManagedBy:    ManagedByValue,
		LabelAppManagedBy: ManagedByValue,
		LabelAppName:      AppNameValue,
	}
	if v := sanitizeLabelValue(owner.Name); v != "" {
		labels[LabelOwnerName] = v
		labels[LabelAppInstance] = v
	}
	if v := sanitizeLabelValue(owner.Namespace); v != "" {
		labels[LabelOwnerNamespace] = v
	}
	if v := sanitizeLabelValue(owner.UID); v != "" {
		labels[LabelOwnerUID] = v
	}
	if v := sanitizeLabelValue(string(component)); v != "" {
		labels[LabelComponent] = v
	}
	if v := sanitizeLabelValue(owner.Target); v != "" {
		labels[LabelTarget] = v
	}
	return labels
}

// Annotations returns deterministic ownership annotations for a reconciled resource.
func Annotations(owner OwnerRef, planDigest string) map[string]string {
	annotations := map[string]string{
		AnnotationGeneration: strconv.FormatInt(owner.Generation, 10),
	}
	if planDigest != "" {
		annotations[AnnotationPlanDigest] = planDigest
	}
	return annotations
}

// KubernetesOwnerReference builds a controller OwnerReference for an OpenClaw object.
func KubernetesOwnerReference(oc *v1alpha1.OpenClaw) metav1.OwnerReference {
	if oc == nil {
		return metav1.OwnerReference{}
	}
	apiVersion := oc.APIVersion
	if apiVersion == "" {
		apiVersion = v1alpha1.GroupVersion.String()
	}
	kind := oc.Kind
	if kind == "" {
		kind = v1alpha1.OpenClawKind
	}
	controller := true
	blockOwnerDeletion := true
	return metav1.OwnerReference{
		APIVersion:         apiVersion,
		Kind:               kind,
		Name:               oc.Name,
		UID:                oc.UID,
		Controller:         &controller,
		BlockOwnerDeletion: &blockOwnerDeletion,
	}
}

// ValidateAttribution verifies that all required ownership labels are present and valid.
func ValidateAttribution(labels map[string]string) error {
	if len(labels) == 0 {
		return fmt.Errorf("%w: labels are empty", ErrInvalidAttribution)
	}
	if labels[LabelManagedBy] != ManagedByValue {
		return fmt.Errorf("%w: %s must be %q", ErrInvalidAttribution, LabelManagedBy, ManagedByValue)
	}
	required := []string{
		LabelOwnerName,
		LabelOwnerNamespace,
		LabelOwnerUID,
		LabelComponent,
	}
	for _, key := range required {
		if strings.TrimSpace(labels[key]) == "" {
			return fmt.Errorf("%w: missing required label %s", ErrInvalidAttribution, key)
		}
	}
	return nil
}

// IsOwnedBy performs a strict attribution check against owner, rejecting foreign or unowned resources.
func IsOwnedBy(labels map[string]string, owner OwnerRef) bool {
	if owner.Name == "" || owner.Namespace == "" || owner.UID == "" {
		return false
	}
	if err := ValidateAttribution(labels); err != nil {
		return false
	}
	return labels[LabelOwnerName] == sanitizeLabelValue(owner.Name) &&
		labels[LabelOwnerNamespace] == sanitizeLabelValue(owner.Namespace) &&
		labels[LabelOwnerUID] == sanitizeLabelValue(owner.UID)
}

// sanitizeLabelValue normalizes a string into an RFC 1123-compliant Kubernetes label value.
func sanitizeLabelValue(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlphaNum || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	cleaned := strings.Trim(b.String(), "-")
	if len(cleaned) > maxLabelValueLength {
		cleaned = strings.TrimRight(cleaned[:maxLabelValueLength], "-")
	}
	return cleaned
}
