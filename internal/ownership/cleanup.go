package ownership

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// CleanupPolicy controls teardown behavior during workload deletion.
type CleanupPolicy struct {
	RetainStorage   bool
	Force           bool
	ContinueOnError bool
}

// CleanupReport records the per-component outcome of a reverse-order teardown.
type CleanupReport struct {
	Deleted  []backend.Component
	Retained []backend.Component
	Errors   map[backend.Component]error
}

// Complete reports whether all teardown steps finished without errors.
func (r CleanupReport) Complete() bool {
	return len(r.Errors) == 0
}

// Cleaner orchestrates deterministic reverse-order teardown across a Backend.
type Cleaner struct{}

// NewCleaner constructs a Cleaner.
func NewCleaner() *Cleaner {
	return &Cleaner{}
}

// Cleanup deletes managed backend components in deterministic reverse order:
// Telemetry -> Runtime -> ModelGateway -> Credentials -> NetworkPolicy -> Storage.
func (c *Cleaner) Cleanup(
	ctx context.Context,
	b backend.Backend,
	ref backend.WorkloadRef,
	retention intent.RetentionPolicy,
	policy CleanupPolicy,
) (CleanupReport, error) {
	report := CleanupReport{
		Errors: make(map[backend.Component]error),
	}
	if b == nil {
		err := errors.New("backend must not be nil")
		return report, err
	}

	retainStorage := policy.RetainStorage || retention != intent.RetentionDelete
	opts := backend.DeleteOptions{
		Force:         policy.Force,
		RetainStorage: &retainStorage,
	}

	type teardownStep struct {
		component backend.Component
		fn        func() error
	}

	steps := []teardownStep{
		{
			component: backend.ComponentTelemetry,
			fn: func() error {
				if tb := b.Telemetry(); tb != nil {
					return tb.DeleteTelemetry(ctx, ref, opts)
				}
				return nil
			},
		},
		{
			component: backend.ComponentRuntime,
			fn: func() error {
				if rb := b.Runtime(); rb != nil {
					return rb.Delete(ctx, ref, opts)
				}
				return nil
			},
		},
		{
			component: backend.ComponentModelGateway,
			fn: func() error {
				if mg := b.ModelGateway(); mg != nil {
					return mg.DeleteGateway(ctx, ref, opts)
				}
				return nil
			},
		},
		{
			component: backend.ComponentCredentials,
			fn: func() error {
				if cb := b.Credentials(); cb != nil {
					return cb.UnbindCredentials(ctx, ref, opts)
				}
				return nil
			},
		},
		{
			component: backend.ComponentNetworkPolicy,
			fn: func() error {
				if np := b.NetworkPolicy(); np != nil {
					return np.DeletePolicy(ctx, ref, opts)
				}
				return nil
			},
		},
		{
			component: backend.ComponentStorage,
			fn: func() error {
				if retainStorage {
					return nil
				}
				if sb := b.Storage(); sb != nil {
					return sb.DeleteStorage(ctx, ref, opts)
				}
				return nil
			},
		},
	}

	var errs []error
	for _, step := range steps {
		if step.component == backend.ComponentStorage && retainStorage {
			report.Retained = append(report.Retained, step.component)
			continue
		}

		err := step.fn()
		if err == nil || errors.Is(err, backend.ErrNotFound) {
			report.Deleted = append(report.Deleted, step.component)
			continue
		}

		wrapped := fmt.Errorf("cleanup %s: %w", step.component, err)
		report.Errors[step.component] = wrapped
		errs = append(errs, wrapped)
		if !policy.ContinueOnError {
			return report, errors.Join(errs...)
		}
	}

	if len(errs) > 0 {
		return report, errors.Join(errs...)
	}
	return report, nil
}

// ReconcileOrphans deterministically prunes observed resource IDs absent from desiredIDs.
// It treats backend.ErrNotFound as idempotent success and continues pruning on error.
func ReconcileOrphans(desiredIDs, observedIDs []string, deleteFn func(id string) error) ([]string, error) {
	desired := make(map[string]struct{}, len(desiredIDs))
	for _, id := range desiredIDs {
		if id != "" {
			desired[id] = struct{}{}
		}
	}

	orphanSet := make(map[string]struct{})
	for _, id := range observedIDs {
		if id == "" {
			continue
		}
		if _, ok := desired[id]; !ok {
			orphanSet[id] = struct{}{}
		}
	}

	orphans := make([]string, 0, len(orphanSet))
	for id := range orphanSet {
		orphans = append(orphans, id)
	}
	sort.Strings(orphans)

	var deleted []string
	var errs []error
	for _, id := range orphans {
		if deleteFn == nil {
			errs = append(errs, fmt.Errorf("delete orphan %q: deleteFn must not be nil", id))
			continue
		}
		err := deleteFn(id)
		if err == nil || errors.Is(err, backend.ErrNotFound) {
			deleted = append(deleted, id)
			continue
		}
		errs = append(errs, fmt.Errorf("delete orphan %q: %w", id, err))
	}

	if len(errs) > 0 {
		return deleted, errors.Join(errs...)
	}
	return deleted, nil
}
