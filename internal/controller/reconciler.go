package controller

import (
	"context"
	"errors"
	"slices"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/status"
)

const (
	eventTypeNormal  = "Normal"
	eventTypeWarning = "Warning"
)

// Reconciler reconciles OpenClaw intent resources against a pluggable Handler
// and updates OpenClawStatus deterministically using internal/status.
type Reconciler struct {
	Store    Store
	Handler  Handler
	Recorder EventRecorder
	Clock    func() metav1.Time
}

// Reconcile brings the observed state and status of the requested OpenClaw
// resource into alignment with its normalized intent.
func (r *Reconciler) Reconcile(ctx context.Context, req Request) (Result, error) {
	if r.Store == nil {
		return Result{}, errors.New("reconciler store is nil")
	}
	if req.Name == "" {
		return Result{}, errors.New("reconcile request name is empty")
	}

	oc, err := r.Store.Get(ctx, req.Namespace, req.Name)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return Result{}, nil
		}
		return Result{}, err
	}

	oc = oc.DeepCopy()
	handler := r.handler()

	if !oc.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, oc, handler)
	}

	if !slices.Contains(oc.Finalizers, FinalizerName) {
		oc.Finalizers = append(oc.Finalizers, FinalizerName)
		updated, err := r.Store.Update(ctx, oc)
		if err != nil {
			return Result{}, err
		}
		oc = updated.DeepCopy()
	}

	now := r.now()
	nextStatus := oc.Status.DeepCopy()
	nextStatus.ObservedGeneration = oc.Generation
	nextStatus.Target = resolveStatusTarget(oc.Spec.Runtime.Target)

	credCond := status.EvaluateCredentialsCondition(oc.Spec, oc.Generation, now)
	status.SetCondition(nextStatus, credCond, now)

	desired, err := intent.Normalize(oc)
	if err != nil {
		r.applyFailureStatus(oc, nextStatus, err, now)
		if err := r.persistStatus(ctx, oc, nextStatus); err != nil {
			return Result{}, err
		}
		return Result{}, nil
	}

	nextStatus.Target = v1alpha1.RuntimeTarget(desired.Runtime.Target)
	status.RecordCapabilityError(nextStatus, nil, oc.Generation, now)

	applyRes, err := handler.Apply(ctx, desired)
	if err != nil {
		if errors.Is(err, intent.ErrCapability) || errors.Is(err, intent.ErrValidation) {
			r.applyFailureStatus(oc, nextStatus, err, now)
			if persistErr := r.persistStatus(ctx, oc, nextStatus); persistErr != nil {
				return Result{}, persistErr
			}
			return Result{}, nil
		}
		r.finalizeReadyAndPhase(nextStatus, oc.Generation, now)
		r.recordEvent(oc, eventTypeWarning, "ReconcileError", err.Error())
		if persistErr := r.persistStatus(ctx, oc, nextStatus); persistErr != nil {
			return Result{}, persistErr
		}
		return Result{}, err
	}

	if applyRes.DurabilityTier != "" {
		nextStatus.DurabilityTier = applyRes.DurabilityTier
	}
	nextStatus.Endpoint = applyRes.Endpoint
	for _, cond := range applyRes.Conditions {
		if cond.ObservedGeneration == 0 {
			cond.ObservedGeneration = oc.Generation
		}
		status.SetCondition(nextStatus, cond, now)
	}
	setDiagnosticsWarnings(nextStatus, applyRes.Warnings)
	r.finalizeReadyAndPhase(nextStatus, oc.Generation, now)

	if err := r.persistStatus(ctx, oc, nextStatus); err != nil {
		return Result{}, err
	}
	return Result{RequeueAfter: applyRes.RequeueAfter}, nil
}

func (r *Reconciler) reconcileDelete(ctx context.Context, oc *v1alpha1.OpenClaw, handler Handler) (Result, error) {
	if !slices.Contains(oc.Finalizers, FinalizerName) {
		return Result{}, nil
	}

	// Best-effort normalization during delete so invalid specs never block cleanup.
	desired, _ := intent.Normalize(oc)
	if err := handler.Delete(ctx, oc.DeepCopy(), desired); err != nil {
		r.recordEvent(oc, eventTypeWarning, "DeleteFailed", err.Error())
		return Result{}, err
	}

	oc.Finalizers = removeString(oc.Finalizers, FinalizerName)
	if _, err := r.Store.Update(ctx, oc); err != nil {
		return Result{}, err
	}
	r.recordEvent(oc, eventTypeNormal, "Deleted", "Finalizer cleanup completed.")
	return Result{}, nil
}

func (r *Reconciler) applyFailureStatus(oc *v1alpha1.OpenClaw, nextStatus *v1alpha1.OpenClawStatus, err error, now metav1.Time) {
	if errors.Is(err, intent.ErrCapability) {
		status.RecordCapabilityError(nextStatus, err, oc.Generation, now)
		r.recordEvent(oc, eventTypeWarning, status.ReasonCapabilityUnsupported, err.Error())
	} else {
		status.RecordCapabilityError(nextStatus, nil, oc.Generation, now)
		status.SetCondition(nextStatus, metav1.Condition{
			Type:               status.ConditionPolicyEnforced,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: oc.Generation,
			Reason:             status.ReasonPolicyViolation,
			Message:            err.Error(),
		}, now)
		r.recordEvent(oc, eventTypeWarning, status.ReasonPolicyViolation, err.Error())
	}
	r.finalizeReadyAndPhase(nextStatus, oc.Generation, now)
}

func (r *Reconciler) finalizeReadyAndPhase(nextStatus *v1alpha1.OpenClawStatus, generation int64, now metav1.Time) {
	readyCond := status.ComputeReadyCondition(nextStatus, generation, now)
	status.SetCondition(nextStatus, readyCond, now)
	nextStatus.Phase = status.ComputePhase(nextStatus)
}

func (r *Reconciler) persistStatus(ctx context.Context, oc *v1alpha1.OpenClaw, nextStatus *v1alpha1.OpenClawStatus) error {
	if equality.Semantic.DeepEqual(oc.Status, *nextStatus) {
		return nil
	}
	updated := oc.DeepCopy()
	updated.Status = *nextStatus
	_, err := r.Store.UpdateStatus(ctx, updated)
	return err
}

func (r *Reconciler) handler() Handler {
	if r.Handler == nil {
		return NoopHandler{}
	}
	return r.Handler
}

func (r *Reconciler) now() metav1.Time {
	if r.Clock != nil {
		return r.Clock()
	}
	return metav1.Now()
}

func (r *Reconciler) recordEvent(oc *v1alpha1.OpenClaw, eventType, reason, message string) {
	if r.Recorder == nil || oc == nil {
		return
	}
	r.Recorder.Event(oc, eventType, reason, message)
}

func resolveStatusTarget(raw v1alpha1.RuntimeTarget) v1alpha1.RuntimeTarget {
	if raw == "" {
		return v1alpha1.RuntimeTargetLocal
	}
	return raw
}

func setDiagnosticsWarnings(st *v1alpha1.OpenClawStatus, warnings []string) {
	if len(warnings) > 0 {
		if st.Diagnostics == nil {
			st.Diagnostics = &v1alpha1.StatusDiagnostics{}
		}
		st.Diagnostics.Warnings = slices.Clone(warnings)
		return
	}
	if st.Diagnostics == nil {
		return
	}
	st.Diagnostics.Warnings = nil
	if st.Diagnostics.LastCapabilityError == "" {
		st.Diagnostics = nil
	}
}

func removeString(items []string, target string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item != target {
			out = append(out, item)
		}
	}
	return out
}
