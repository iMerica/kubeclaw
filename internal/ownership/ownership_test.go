package ownership

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func testOpenClaw() *v1alpha1.OpenClaw {
	return &v1alpha1.OpenClaw{
		TypeMeta: metav1.TypeMeta{
			APIVersion: v1alpha1.GroupVersion.String(),
			Kind:       v1alpha1.OpenClawKind,
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:       "agent-alpha",
			Namespace:  "team-a",
			UID:        types.UID("11111111-2222-3333-4444-555555555555"),
			Generation: 7,
		},
		Spec: v1alpha1.OpenClawSpec{
			Runtime: v1alpha1.RuntimeSpec{
				Target: v1alpha1.RuntimeTargetKubernetes,
			},
		},
	}
}

func TestLabelsAndAttribution(t *testing.T) {
	oc := testOpenClaw()
	owner := OwnerRefFromOpenClaw(oc)
	labels := Labels(owner, backend.ComponentRuntime)

	if err := ValidateAttribution(labels); err != nil {
		t.Fatalf("expected valid attribution, got %v", err)
	}
	if !IsOwnedBy(labels, owner) {
		t.Fatalf("expected resource to be owned by %+v", owner)
	}

	// Cross-namespace rejection.
	otherNS := owner
	otherNS.Namespace = "team-b"
	if IsOwnedBy(labels, otherNS) {
		t.Fatal("expected cross-namespace owner check to fail")
	}

	// UID mismatch rejection.
	otherUID := owner
	otherUID.UID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if IsOwnedBy(labels, otherUID) {
		t.Fatal("expected UID mismatch owner check to fail")
	}

	// Missing required label rejection.
	for _, key := range []string{LabelManagedBy, LabelOwnerName, LabelOwnerNamespace, LabelOwnerUID, LabelComponent} {
		cloned := make(map[string]string, len(labels))
		for k, v := range labels {
			cloned[k] = v
		}
		delete(cloned, key)
		if err := ValidateAttribution(cloned); err == nil {
			t.Fatalf("expected ValidateAttribution to fail when %s is missing", key)
		}
		if IsOwnedBy(cloned, owner) {
			t.Fatalf("expected IsOwnedBy to fail when %s is missing", key)
		}
	}

	// Foreign manager rejection.
	foreign := make(map[string]string, len(labels))
	for k, v := range labels {
		foreign[k] = v
	}
	foreign[LabelManagedBy] = "helm"
	if err := ValidateAttribution(foreign); err == nil {
		t.Fatal("expected ValidateAttribution to reject foreign managed-by")
	}
	if IsOwnedBy(foreign, owner) {
		t.Fatal("expected IsOwnedBy to reject foreign managed-by")
	}
}

func TestLabelSanitizationAndAnnotations(t *testing.T) {
	longName := "Agent_Alpha.With.Invalid/Chars-" + strings.Repeat("x", 80)
	owner := OwnerRef{
		Namespace:  "Team_A",
		Name:       longName,
		UID:        "UID-1234",
		Generation: 12,
		Target:     "kubernetes",
	}

	labelsA := Labels(owner, backend.ComponentModelGateway)
	labelsB := Labels(owner, backend.ComponentModelGateway)
	if !reflect.DeepEqual(labelsA, labelsB) {
		t.Fatalf("expected deterministic labels, got %v vs %v", labelsA, labelsB)
	}

	for k, v := range labelsA {
		if len(v) > maxLabelValueLength {
			t.Fatalf("label %s exceeds max length (%d): %q", k, len(v), v)
		}
		if strings.ToLower(v) != v {
			t.Fatalf("label %s is not lowercase RFC 1123: %q", k, v)
		}
		if strings.HasPrefix(v, "-") || strings.HasSuffix(v, "-") {
			t.Fatalf("label %s has leading/trailing hyphen: %q", k, v)
		}
	}

	ann := Annotations(owner, "sha256:abc123")
	if ann[AnnotationGeneration] != "12" {
		t.Fatalf("expected generation annotation 12, got %q", ann[AnnotationGeneration])
	}
	if ann[AnnotationPlanDigest] != "sha256:abc123" {
		t.Fatalf("expected plan digest annotation sha256:abc123, got %q", ann[AnnotationPlanDigest])
	}
}

func TestKubernetesOwnerReference(t *testing.T) {
	oc := testOpenClaw()
	ref := KubernetesOwnerReference(oc)

	if ref.APIVersion != "kubeclaw.ai/v1alpha1" {
		t.Fatalf("unexpected APIVersion: %q", ref.APIVersion)
	}
	if ref.Kind != "OpenClaw" {
		t.Fatalf("unexpected Kind: %q", ref.Kind)
	}
	if ref.Name != oc.Name || ref.UID != oc.UID {
		t.Fatalf("unexpected Name/UID: %+v", ref)
	}
	if ref.Controller == nil || !*ref.Controller {
		t.Fatal("expected Controller=true")
	}
	if ref.BlockOwnerDeletion == nil || !*ref.BlockOwnerDeletion {
		t.Fatal("expected BlockOwnerDeletion=true")
	}

	// Defaults GVK when TypeMeta is empty.
	ocNoTypeMeta := testOpenClaw()
	ocNoTypeMeta.TypeMeta = metav1.TypeMeta{}
	refDefault := KubernetesOwnerReference(ocNoTypeMeta)
	if refDefault.APIVersion != v1alpha1.GroupVersion.String() || refDefault.Kind != v1alpha1.OpenClawKind {
		t.Fatalf("expected defaulted GVK, got %s %s", refDefault.APIVersion, refDefault.Kind)
	}
}

type mockBackend struct {
	order []backend.Component
	errs  map[backend.Component]error
}

func (m *mockBackend) Target() intent.RuntimeTarget { return intent.TargetKubernetes }
func (m *mockBackend) Name() string               { return "mock" }
func (m *mockBackend) Capabilities(context.Context) (backend.Capabilities, error) {
	return backend.Capabilities{}, nil
}
func (m *mockBackend) Runtime() backend.RuntimeBackend             { return m }
func (m *mockBackend) NetworkPolicy() backend.NetworkPolicyBackend { return m }
func (m *mockBackend) Credentials() backend.CredentialBackend      { return m }
func (m *mockBackend) ModelGateway() backend.ModelGatewayBackend   { return m }
func (m *mockBackend) Storage() backend.StorageBackend             { return m }
func (m *mockBackend) Telemetry() backend.TelemetryBackend         { return m }

func (m *mockBackend) record(c backend.Component) error {
	m.order = append(m.order, c)
	return m.errs[c]
}

func (m *mockBackend) Preflight(context.Context) (backend.PreflightResult, error) {
	return backend.PreflightResult{}, nil
}
func (m *mockBackend) Ensure(context.Context, *intent.OpenClawIntent, backend.ApplyOptions) (backend.RuntimeStatus, error) {
	return backend.RuntimeStatus{}, nil
}
func (m *mockBackend) Delete(context.Context, backend.WorkloadRef, backend.DeleteOptions) error {
	return m.record(backend.ComponentRuntime)
}
func (m *mockBackend) Suspend(context.Context, backend.WorkloadRef) (backend.RuntimeStatus, error) {
	return backend.RuntimeStatus{}, nil
}
func (m *mockBackend) Resume(context.Context, backend.WorkloadRef) (backend.RuntimeStatus, error) {
	return backend.RuntimeStatus{}, nil
}
func (m *mockBackend) Status(context.Context, backend.WorkloadRef) (backend.RuntimeStatus, error) {
	return backend.RuntimeStatus{}, nil
}
func (m *mockBackend) ApplyPolicy(context.Context, *intent.OpenClawIntent, backend.ApplyOptions) (backend.PolicyStatus, error) {
	return backend.PolicyStatus{}, nil
}
func (m *mockBackend) DeletePolicy(context.Context, backend.WorkloadRef, backend.DeleteOptions) error {
	return m.record(backend.ComponentNetworkPolicy)
}
func (m *mockBackend) VerifyEnforcement(context.Context, backend.WorkloadRef) (backend.PolicyStatus, error) {
	return backend.PolicyStatus{}, nil
}
func (m *mockBackend) ValidateSources(context.Context, *intent.OpenClawIntent) error { return nil }
func (m *mockBackend) BindCredentials(context.Context, *intent.OpenClawIntent, backend.ApplyOptions) (backend.CredentialStatus, error) {
	return backend.CredentialStatus{}, nil
}
func (m *mockBackend) UnbindCredentials(context.Context, backend.WorkloadRef, backend.DeleteOptions) error {
	return m.record(backend.ComponentCredentials)
}
func (m *mockBackend) ReconcileGateway(context.Context, *intent.OpenClawIntent, backend.ApplyOptions) (backend.GatewayStatus, error) {
	return backend.GatewayStatus{}, nil
}
func (m *mockBackend) DeleteGateway(context.Context, backend.WorkloadRef, backend.DeleteOptions) error {
	return m.record(backend.ComponentModelGateway)
}
func (m *mockBackend) GatewayStatus(context.Context, backend.WorkloadRef) (backend.GatewayStatus, error) {
	return backend.GatewayStatus{}, nil
}
func (m *mockBackend) EnsureStorage(context.Context, *intent.OpenClawIntent, backend.ApplyOptions) (backend.StorageStatus, error) {
	return backend.StorageStatus{}, nil
}
func (m *mockBackend) DeleteStorage(context.Context, backend.WorkloadRef, backend.DeleteOptions) error {
	return m.record(backend.ComponentStorage)
}
func (m *mockBackend) DurabilityTier(context.Context, backend.WorkloadRef) (v1alpha1.DurabilityTier, error) {
	return "", nil
}
func (m *mockBackend) ConfigureTelemetry(context.Context, *intent.OpenClawIntent, backend.TelemetryConfig, backend.ApplyOptions) (backend.TelemetryStatus, error) {
	return backend.TelemetryStatus{}, nil
}
func (m *mockBackend) DeleteTelemetry(context.Context, backend.WorkloadRef, backend.DeleteOptions) error {
	return m.record(backend.ComponentTelemetry)
}

func TestCleanerReverseOrderAndRetention(t *testing.T) {
	cleaner := NewCleaner()
	ref := backend.WorkloadRef{Namespace: "team-a", Name: "agent-alpha", Generation: 1, Target: intent.TargetKubernetes}

	// 1. Retention=delete tears down all 6 components in reverse order.
	mbDelete := &mockBackend{errs: map[backend.Component]error{}}
	report, err := cleaner.Cleanup(context.Background(), mbDelete, ref, intent.RetentionDelete, CleanupPolicy{})
	if err != nil {
		t.Fatalf("unexpected cleanup error: %v", err)
	}
	if !report.Complete() {
		t.Fatalf("expected Complete()=true, got errors: %v", report.Errors)
	}
	wantOrder := []backend.Component{
		backend.ComponentTelemetry,
		backend.ComponentRuntime,
		backend.ComponentModelGateway,
		backend.ComponentCredentials,
		backend.ComponentNetworkPolicy,
		backend.ComponentStorage,
	}
	if !reflect.DeepEqual(mbDelete.order, wantOrder) {
		t.Fatalf("unexpected teardown order: got %v, want %v", mbDelete.order, wantOrder)
	}
	if !reflect.DeepEqual(report.Deleted, wantOrder) {
		t.Fatalf("unexpected Deleted: got %v, want %v", report.Deleted, wantOrder)
	}
	if len(report.Retained) != 0 {
		t.Fatalf("expected no Retained components, got %v", report.Retained)
	}

	// 2. Retention=retain skips storage deletion and records Retained.
	mbRetain := &mockBackend{errs: map[backend.Component]error{}}
	report, err = cleaner.Cleanup(context.Background(), mbRetain, ref, intent.RetentionRetain, CleanupPolicy{})
	if err != nil {
		t.Fatalf("unexpected cleanup error: %v", err)
	}
	if !report.Complete() {
		t.Fatalf("expected Complete()=true, got errors: %v", report.Errors)
	}
	wantRetainOrder := wantOrder[:5]
	if !reflect.DeepEqual(mbRetain.order, wantRetainOrder) {
		t.Fatalf("unexpected teardown order with retain: got %v, want %v", mbRetain.order, wantRetainOrder)
	}
	if !reflect.DeepEqual(report.Retained, []backend.Component{backend.ComponentStorage}) {
		t.Fatalf("expected storage retained, got %v", report.Retained)
	}
}

func TestCleanerIdempotentNotFoundAndPartialFailure(t *testing.T) {
	cleaner := NewCleaner()
	ref := backend.WorkloadRef{Namespace: "team-a", Name: "agent-alpha", Target: intent.TargetKubernetes}

	// ErrNotFound is treated as idempotent success.
	mbNotFound := &mockBackend{
		errs: map[backend.Component]error{
			backend.ComponentTelemetry: backend.ErrNotFound,
			backend.ComponentRuntime:   backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound, "missing", "", nil),
		},
	}
	report, err := cleaner.Cleanup(context.Background(), mbNotFound, ref, intent.RetentionDelete, CleanupPolicy{})
	if err != nil {
		t.Fatalf("expected ErrNotFound to be idempotent, got %v", err)
	}
	if !report.Complete() || len(report.Deleted) != 6 {
		t.Fatalf("expected all 6 components deleted/idempotent, got %+v", report)
	}

	// ContinueOnError=true aggregates errors and still cleans up remaining components.
	errGW := errors.New("gateway timeout")
	errNet := errors.New("policy locked")
	mbPartial := &mockBackend{
		errs: map[backend.Component]error{
			backend.ComponentModelGateway:  errGW,
			backend.ComponentNetworkPolicy: errNet,
		},
	}
	report, err = cleaner.Cleanup(context.Background(), mbPartial, ref, intent.RetentionDelete, CleanupPolicy{ContinueOnError: true})
	if err == nil {
		t.Fatal("expected aggregated error on partial failure")
	}
	if report.Complete() {
		t.Fatal("expected Complete()=false on partial failure")
	}
	if len(mbPartial.order) != 6 {
		t.Fatalf("expected all 6 components attempted when ContinueOnError=true, got %v", mbPartial.order)
	}
	if !errors.Is(err, errGW) || !errors.Is(err, errNet) {
		t.Fatalf("expected joined error to wrap both failures, got %v", err)
	}
	if len(report.Errors) != 2 {
		t.Fatalf("expected 2 component errors, got %v", report.Errors)
	}

	// ContinueOnError=false stops at first failure.
	mbStop := &mockBackend{
		errs: map[backend.Component]error{
			backend.ComponentRuntime: errGW,
		},
	}
	report, err = cleaner.Cleanup(context.Background(), mbStop, ref, intent.RetentionDelete, CleanupPolicy{ContinueOnError: false})
	if err == nil {
		t.Fatal("expected error when ContinueOnError=false")
	}
	wantStoppedOrder := []backend.Component{backend.ComponentTelemetry, backend.ComponentRuntime}
	if !reflect.DeepEqual(mbStop.order, wantStoppedOrder) {
		t.Fatalf("expected early stop at Runtime, got %v", mbStop.order)
	}
}

func TestReconcileOrphans(t *testing.T) {
	desired := []string{"res-1", "res-2"}
	observed := []string{"res-3", "res-1", "res-2", "res-0", "res-3"}

	var calls []string
	deleted, err := ReconcileOrphans(desired, observed, func(id string) error {
		calls = append(calls, id)
		if id == "res-0" {
			return backend.ErrNotFound
		}
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected ReconcileOrphans error: %v", err)
	}
	want := []string{"res-0", "res-3"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("expected sorted orphan deletion calls %v, got %v", want, calls)
	}
	if !reflect.DeepEqual(deleted, want) {
		t.Fatalf("expected deleted %v, got %v", want, deleted)
	}

	// Partial failure still attempts all orphans and aggregates errors.
	errFail := errors.New("delete failed")
	deleted, err = ReconcileOrphans([]string{"keep"}, []string{"b", "a", "keep"}, func(id string) error {
		if id == "a" {
			return errFail
		}
		return nil
	})
	if !errors.Is(err, errFail) {
		t.Fatalf("expected errFail, got %v", err)
	}
	if !reflect.DeepEqual(deleted, []string{"b"}) {
		t.Fatalf("expected b to still be deleted, got %v", deleted)
	}
}
