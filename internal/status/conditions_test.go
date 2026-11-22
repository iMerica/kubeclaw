package status

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

func TestSetConditionDeterministicOrderingAndTransitionTime(t *testing.T) {
	t0 := metav1.NewTime(time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC))
	t1 := metav1.NewTime(t0.Add(5 * time.Minute))
	t2 := metav1.NewTime(t0.Add(10 * time.Minute))

	var st v1alpha1.OpenClawStatus

	// Insert out of alphabetical order.
	SetCondition(&st, metav1.Condition{
		Type:    ConditionStorageReady,
		Status:  metav1.ConditionTrue,
		Reason:  ReasonReady,
		Message: "storage ok",
	}, t0)
	SetCondition(&st, metav1.Condition{
		Type:    ConditionCapabilitiesSatisfied,
		Status:  metav1.ConditionTrue,
		Reason:  ReasonReady,
		Message: "caps ok",
	}, t0)
	SetCondition(&st, metav1.Condition{
		Type:    ConditionPolicyEnforced,
		Status:  metav1.ConditionTrue,
		Reason:  ReasonReady,
		Message: "policy ok",
	}, t0)

	expectedOrder := []string{
		ConditionCapabilitiesSatisfied,
		ConditionPolicyEnforced,
		ConditionStorageReady,
	}
	if len(st.Conditions) != len(expectedOrder) {
		t.Fatalf("expected %d conditions, got %d", len(expectedOrder), len(st.Conditions))
	}
	for i, want := range expectedOrder {
		if st.Conditions[i].Type != want {
			t.Fatalf("condition[%d] = %q, want %q", i, st.Conditions[i].Type, want)
		}
	}

	// Updating with same status preserves LastTransitionTime.
	SetCondition(&st, metav1.Condition{
		Type:    ConditionStorageReady,
		Status:  metav1.ConditionTrue,
		Reason:  ReasonReady,
		Message: "storage still ok",
	}, t1)
	got, ok := GetCondition(&st, ConditionStorageReady)
	if !ok {
		t.Fatal("missing ConditionStorageReady")
	}
	if !got.LastTransitionTime.Equal(&t0) {
		t.Fatalf("expected LastTransitionTime %v preserved, got %v", t0, got.LastTransitionTime)
	}
	if got.Message != "storage still ok" {
		t.Fatalf("expected updated message, got %q", got.Message)
	}

	// Changing status updates LastTransitionTime.
	SetCondition(&st, metav1.Condition{
		Type:    ConditionStorageReady,
		Status:  metav1.ConditionFalse,
		Reason:  ReasonStorageUnavailable,
		Message: "volume detached",
	}, t2)
	got, _ = GetCondition(&st, ConditionStorageReady)
	if !got.LastTransitionTime.Equal(&t2) {
		t.Fatalf("expected LastTransitionTime updated to %v, got %v", t2, got.LastTransitionTime)
	}
}

func TestComputeReadyConditionRollup(t *testing.T) {
	now := metav1.NewTime(time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC))

	t.Run("missing conditions returns Reconciling", func(t *testing.T) {
		var st v1alpha1.OpenClawStatus
		ready := ComputeReadyCondition(&st, 1, now)
		if ready.Status != metav1.ConditionFalse || ready.Reason != ReasonReconciling {
			t.Fatalf("got %s (%s), want False (Reconciling)", ready.Status, ready.Reason)
		}
	})

	t.Run("all satisfied returns Ready=True", func(t *testing.T) {
		var st v1alpha1.OpenClawStatus
		for _, ct := range []string{
			ConditionCapabilitiesSatisfied,
			ConditionSandboxVerified,
			ConditionPolicyEnforced,
			ConditionStorageReady,
			ConditionModelGatewayReady,
			ConditionCredentialsMediated,
		} {
			SetCondition(&st, metav1.Condition{
				Type:   ct,
				Status: metav1.ConditionTrue,
				Reason: ReasonReady,
			}, now)
		}
		ready := ComputeReadyCondition(&st, 2, now)
		if ready.Status != metav1.ConditionTrue || ready.Reason != ReasonReady {
			t.Fatalf("got %s (%s), want True (Ready)", ready.Status, ready.Reason)
		}
		SetCondition(&st, ready, now)
		if phase := ComputePhase(&st); phase != v1alpha1.OpenClawPhaseReady {
			t.Fatalf("got phase %q, want %q", phase, v1alpha1.OpenClawPhaseReady)
		}
	})

	t.Run("blocking failure surfaces highest priority reason", func(t *testing.T) {
		var st v1alpha1.OpenClawStatus
		SetCondition(&st, metav1.Condition{
			Type:    ConditionCapabilitiesSatisfied,
			Status:  metav1.ConditionFalse,
			Reason:  ReasonCapabilityUnsupported,
			Message: "strict isolation unsupported",
		}, now)
		SetCondition(&st, metav1.Condition{
			Type:    ConditionStorageReady,
			Status:  metav1.ConditionFalse,
			Reason:  ReasonStorageUnavailable,
			Message: "storage missing",
		}, now)

		ready := ComputeReadyCondition(&st, 3, now)
		if ready.Status != metav1.ConditionFalse || ready.Reason != ReasonCapabilityUnsupported {
			t.Fatalf("got %s (%s), want False (%s)", ready.Status, ready.Reason, ReasonCapabilityUnsupported)
		}
		if phase := ComputePhase(&st); phase != v1alpha1.OpenClawPhaseFailed {
			t.Fatalf("got phase %q, want %q", phase, v1alpha1.OpenClawPhaseFailed)
		}
	})
}

func TestC03UnsafeEnvCredentials(t *testing.T) {
	now := metav1.NewTime(time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC))

	safeSpec := v1alpha1.OpenClawSpec{
		Credentials: map[string]v1alpha1.CredentialSpec{
			"github": {
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "gh", Key: "token"}},
				Expose: v1alpha1.CredentialExposeMediated,
			},
		},
	}
	safeCond := EvaluateCredentialsCondition(safeSpec, 1, now)
	if safeCond.Status != metav1.ConditionTrue || safeCond.Reason != ReasonReady {
		t.Fatalf("expected CredentialsMediated=True for mediated spec, got %s (%s)", safeCond.Status, safeCond.Reason)
	}

	unsafeSpec := v1alpha1.OpenClawSpec{
		Credentials: map[string]v1alpha1.CredentialSpec{
			"legacy": {
				Source:         v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "leg", Key: "key"}},
				Expose:         v1alpha1.CredentialExposeEnv,
				UnsafeAllowEnv: true,
			},
		},
	}
	unsafeCond := EvaluateCredentialsCondition(unsafeSpec, 1, now)
	if unsafeCond.Status != metav1.ConditionFalse || unsafeCond.Reason != ReasonUnsafeEnvCredentialsActive {
		t.Fatalf("C-03 violated: expected False (%s), got %s (%s)", ReasonUnsafeEnvCredentialsActive, unsafeCond.Status, unsafeCond.Reason)
	}

	// When all blocking conditions are True and CredentialsMediated=False (UnsafeEnvCredentialsActive),
	// Ready is True and Phase is Degraded.
	var st v1alpha1.OpenClawStatus
	for _, ct := range []string{
		ConditionCapabilitiesSatisfied,
		ConditionSandboxVerified,
		ConditionPolicyEnforced,
		ConditionStorageReady,
		ConditionModelGatewayReady,
	} {
		SetCondition(&st, metav1.Condition{Type: ct, Status: metav1.ConditionTrue, Reason: ReasonReady}, now)
	}
	SetCondition(&st, unsafeCond, now)
	ready := ComputeReadyCondition(&st, 1, now)
	SetCondition(&st, ready, now)
	if ready.Status != metav1.ConditionTrue {
		t.Fatalf("expected Ready=True with unsafe env fallback, got %s (%s)", ready.Status, ready.Reason)
	}
	if phase := ComputePhase(&st); phase != v1alpha1.OpenClawPhaseDegraded {
		t.Fatalf("expected phase Degraded, got %q", phase)
	}
}

func TestRecordCapabilityErrorAndSummary(t *testing.T) {
	now := metav1.NewTime(time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC))
	st := v1alpha1.OpenClawStatus{
		Target:         v1alpha1.RuntimeTargetLocal,
		DurabilityTier: v1alpha1.DurabilityTierSyncCheckpoint,
	}

	RecordCapabilityError(&st, errors.New("maxSessions > 1 unsupported"), 4, now)
	if st.Diagnostics == nil || st.Diagnostics.LastCapabilityError == "" {
		t.Fatal("expected LastCapabilityError to be recorded")
	}
	capCond, ok := GetCondition(&st, ConditionCapabilitiesSatisfied)
	if !ok || capCond.Status != metav1.ConditionFalse || capCond.Reason != ReasonCapabilityUnsupported {
		t.Fatalf("unexpected CapabilitiesSatisfied condition: %+v", capCond)
	}
	st.Phase = ComputePhase(&st)
	sum := Summary(&st)
	if !strings.Contains(sum, "phase=Failed") || !strings.Contains(sum, "durability=SyncCheckpoint") {
		t.Fatalf("unexpected summary: %q", sum)
	}

	// Clearing capability error resets LastCapabilityError and flips condition to True.
	RecordCapabilityError(&st, nil, 5, now)
	if st.Diagnostics.LastCapabilityError != "" {
		t.Fatalf("expected LastCapabilityError cleared, got %q", st.Diagnostics.LastCapabilityError)
	}
	capCond, _ = GetCondition(&st, ConditionCapabilitiesSatisfied)
	if capCond.Status != metav1.ConditionTrue {
		t.Fatalf("expected CapabilitiesSatisfied=True after clearing error, got %s", capCond.Status)
	}
}

func TestZeroBackendTermsInStatusContract(t *testing.T) {
	forbidden := []string{
		"Actor",
		"WorkerPool",
		"SandboxConfig",
		"CSIDriverConfig",
		"durableDir",
		"sbx",
		"gVisor",
		"Agentgateway",
		"EgressPolicy",
		"PVC",
	}

	files := []string{
		filepath.Join("..", "..", "api", "v1alpha1", "status_types.go"),
		"conditions.go",
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		text := string(data)
		for _, term := range forbidden {
			if strings.Contains(text, term) {
				t.Fatalf("forbidden backend term %q found in %s", term, f)
			}
		}
	}
}
