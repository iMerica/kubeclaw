package uninstall

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/iMerica/kubeclaw/internal/install/dependencies"
	"k8s.io/client-go/kubernetes/fake"
)

type fakeRemover struct {
	removed []string
}

func (r *fakeRemover) RemoveComponent(_ context.Context, rec dependencies.OwnershipRecord) error {
	r.removed = append(r.removed, rec.Component)
	return nil
}

type fakeCleaner struct {
	called  bool
	deleted []string
}

func (c *fakeCleaner) DeleteDurableData(_ context.Context) ([]string, error) {
	c.called = true
	return c.deleted, nil
}

func seedLedger(t *testing.T, store dependencies.RecordStore) {
	t.Helper()
	err := store.Save(context.Background(), map[string]dependencies.OwnershipRecord{
		"agent-substrate": {Component: "agent-substrate", ManagedBy: dependencies.OwnerManagedBy},
		"gvisor":          {Component: "gvisor", ManagedBy: dependencies.OwnerManagedBy},
		"agentgateway":    {Component: "agentgateway", ManagedBy: dependencies.OwnerManagedBy},
		"chromium":        {Component: "chromium", ManagedBy: dependencies.OwnerManagedBy},
		"openclaw":        {Component: "openclaw", ManagedBy: dependencies.OwnerManagedBy},
		"user-cni":        {Component: "user-cni", ManagedBy: "helm"},
	})
	if err != nil {
		t.Fatalf("seed ledger: %v", err)
	}
}

func TestDefaultUninstallPreservesDurableDataAndLeavesNoOrphans(t *testing.T) {
	client := fake.NewSimpleClientset()
	store := dependencies.NewKubeRecordStore(client, "", "")
	seedLedger(t, store)

	remover := &fakeRemover{}
	cleaner := &fakeCleaner{deleted: []string{"workspace-vol", "openclaw-state-vol"}}
	u := NewUninstaller(store, remover, cleaner)

	rep, err := u.Uninstall(context.Background(), Options{})
	if err != nil {
		t.Fatalf("default uninstall failed: %v", err)
	}
	wantRemoved := []string{"openclaw", "chromium", "agentgateway", "gvisor", "agent-substrate"}
	if !reflect.DeepEqual(rep.RemovedComponents, wantRemoved) {
		t.Fatalf("unexpected removal order: got %v, want %v", rep.RemovedComponents, wantRemoved)
	}
	if !reflect.DeepEqual(rep.SkippedForeign, []string{"user-cni"}) {
		t.Fatalf("expected foreign user-cni skipped, got %v", rep.SkippedForeign)
	}
	if !rep.DurableDataRetained || cleaner.called {
		t.Fatalf("default uninstall must preserve durable data")
	}
	if rep.OrphansRemaining != 0 {
		t.Fatalf("expected 0 orphans remaining, got %d", rep.OrphansRemaining)
	}

	// Verify ledger only retains foreign-owned entry.
	after, err := store.Load(context.Background())
	if err != nil {
		t.Fatalf("reload ledger: %v", err)
	}
	if len(after) != 1 || after["user-cni"].ManagedBy != "helm" {
		t.Fatalf("expected only foreign record in ledger, got %+v", after)
	}
}

func TestDeleteDurableDataRequiresExplicitConfirmation(t *testing.T) {
	client := fake.NewSimpleClientset()
	store := dependencies.NewKubeRecordStore(client, "", "")
	seedLedger(t, store)

	remover := &fakeRemover{}
	cleaner := &fakeCleaner{deleted: []string{"workspace-vol"}}
	u := NewUninstaller(store, remover, cleaner)

	// Missing or wrong confirmation must fail closed before removing anything.
	if _, err := u.Uninstall(context.Background(), Options{
		DeleteDurableData: true,
		Confirmation:      "yes",
	}); !errors.Is(err, ErrConfirmationRequired) {
		t.Fatalf("expected ErrConfirmationRequired, got %v", err)
	}
	if len(remover.removed) != 0 || cleaner.called {
		t.Fatalf("unconfirmed destructive uninstall must not mutate anything")
	}

	// Exact confirmation deletes durable data.
	rep, err := u.Uninstall(context.Background(), Options{
		DeleteDurableData: true,
		Confirmation:      ConfirmDeleteDataToken,
	})
	if err != nil {
		t.Fatalf("confirmed destructive uninstall failed: %v", err)
	}
	if rep.DurableDataRetained || !cleaner.called || len(rep.DeletedDurableData) != 1 {
		t.Fatalf("expected durable data deleted, got %+v", rep)
	}
}
