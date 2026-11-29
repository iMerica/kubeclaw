package uninstall

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/iMerica/kubeclaw/internal/install/dependencies"
)

const (
	// ConfirmDeleteDataToken is the exact confirmation phrase required when
	// DeleteDurableData is true (fail-closed destructive confirmation).
	ConfirmDeleteDataToken = "DELETE-DURABLE-DATA"
)

var (
	// ErrConfirmationRequired is returned when DeleteDurableData is requested
	// without the exact ConfirmDeleteDataToken.
	ErrConfirmationRequired = errors.New("explicit destructive confirmation required to delete durable data")
)

// ComponentRemover deletes a KubeClaw-owned dependency component.
type ComponentRemover interface {
	RemoveComponent(ctx context.Context, rec dependencies.OwnershipRecord) error
}

// DurableDataCleaner deletes Tier 1/2 persistent storage when explicitly confirmed.
type DurableDataCleaner interface {
	DeleteDurableData(ctx context.Context) (deleted []string, err error)
}

// Options controls uninstall and data-retention semantics.
type Options struct {
	// DeleteDurableData requests deletion of Tier 1/2 persistent state.
	// Defaults to false (durable state preserved).
	DeleteDurableData bool
	// Confirmation must equal ConfirmDeleteDataToken when DeleteDurableData is true.
	Confirmation string
	// DryRun computes the removal plan without deleting any resources.
	DryRun bool
}

// Report summarizes what was removed, skipped (foreign-owned), and retained.
type Report struct {
	RemovedComponents   []string `json:"removedComponents,omitempty"`
	SkippedForeign      []string `json:"skippedForeign,omitempty"`
	DurableDataRetained bool     `json:"durableDataRetained"`
	DeletedDurableData  []string `json:"deletedDurableData,omitempty"`
	OrphansRemaining    int      `json:"orphansRemaining"`
	DryRun              bool     `json:"dryRun"`
}

// Uninstaller removes KubeClaw-owned dependencies while preserving durable
// user/application state by default.
type Uninstaller struct {
	store   dependencies.RecordStore
	remover ComponentRemover
	cleaner DurableDataCleaner
}

// NewUninstaller constructs an Uninstaller.
func NewUninstaller(store dependencies.RecordStore, remover ComponentRemover, cleaner DurableDataCleaner) *Uninstaller {
	return &Uninstaller{
		store:   store,
		remover: remover,
		cleaner: cleaner,
	}
}

// Uninstall removes KubeClaw-owned components in reverse dependency order,
// leaves foreign-owned resources untouched, and preserves durable data unless
// DeleteDurableData + ConfirmDeleteDataToken are both provided.
func (u *Uninstaller) Uninstall(ctx context.Context, opts Options) (Report, error) {
	if u == nil || u.store == nil || u.remover == nil {
		return Report{}, fmt.Errorf("uninstaller store and remover must be non-nil")
	}
	if opts.DeleteDurableData && opts.Confirmation != ConfirmDeleteDataToken {
		return Report{DurableDataRetained: true}, fmt.Errorf("%w: pass confirmation %q", ErrConfirmationRequired, ConfirmDeleteDataToken)
	}

	records, err := u.store.Load(ctx)
	if err != nil {
		return Report{DurableDataRetained: true}, err
	}

	rep := Report{
		DurableDataRetained: !opts.DeleteDurableData,
		DryRun:              opts.DryRun,
	}

	// Deterministic reverse removal order: workloads first, control plane last.
	order := reverseOrder(records)
	remaining := make(map[string]dependencies.OwnershipRecord, len(records))

	for _, name := range order {
		rec := records[name]
		if rec.ManagedBy != dependencies.OwnerManagedBy {
			rep.SkippedForeign = append(rep.SkippedForeign, name)
			remaining[name] = rec
			continue
		}
		if !opts.DryRun {
			if err := u.remover.RemoveComponent(ctx, rec); err != nil {
				return rep, fmt.Errorf("remove component %q: %w", name, err)
			}
		}
		rep.RemovedComponents = append(rep.RemovedComponents, name)
	}

	if !opts.DryRun {
		if err := u.store.Save(ctx, remaining); err != nil {
			return rep, fmt.Errorf("update ownership ledger after uninstall: %w", err)
		}
		if opts.DeleteDurableData {
			if u.cleaner == nil {
				return rep, fmt.Errorf("durable data cleaner is not configured")
			}
			deleted, err := u.cleaner.DeleteDurableData(ctx)
			if err != nil {
				return rep, fmt.Errorf("delete durable data: %w", err)
			}
			rep.DeletedDurableData = deleted
			rep.DurableDataRetained = false
		}
	}

	// Count any KubeClaw-owned entries still left in the ledger (should be 0).
	for _, rec := range remaining {
		if rec.ManagedBy == dependencies.OwnerManagedBy {
			rep.OrphansRemaining++
		}
	}
	return rep, nil
}

var canonicalRemovalOrder = []string{
	"openclaw",
	"chromium",
	"agentgateway",
	"gvisor",
	"agent-substrate",
}

func reverseOrder(records map[string]dependencies.OwnershipRecord) []string {
	seen := make(map[string]bool, len(records))
	var out []string
	for _, name := range canonicalRemovalOrder {
		if _, ok := records[name]; ok {
			out = append(out, name)
			seen[name] = true
		}
	}
	var extra []string
	for name := range records {
		if !seen[name] {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	return append(out, extra...)
}
